<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;
use ThreatSuite\Modules\URLScope\SsrfGuard;

/**
 * RFC 9224 IANA-bootstrap RDAP adapter for domain registration context.
 * Does NOT hard-code rdap.org. Strips registrant PII (names, emails, phones, postal addresses) by default.
 */
final class RdapAdapter implements ProviderAdapterInterface
{
    public const ADAPTER_VERSION = '2.0.0';
    public const BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
    public const BOOTSTRAP_TTL = 86400;         // 24 hours
    public const BOOTSTRAP_STALE_MAX = 604800;  // 7 days stale-on-error
    public const DEFAULT_POSITIVE_TTL = 86400;  // 24 hours
    public const DEFAULT_NEGATIVE_TTL = 21600;  // 6 hours
    public const ATTRIBUTION = 'Registration data retrieved via authoritative IANA-bootstrapped RDAP service.';
    public const TERMS_URL = 'https://www.icann.org/en/contracted-parties/registry-operators/resources/registration-data-access-protocol';

    /** @var array<string, list<string>>|null */
    private ?array $bootstrapMap = null;
    private int $bootstrapFetchedAt = 0;

    private readonly ProviderRateLimiter $rateLimiter;

    public function __construct(
        private readonly HttpTransport $http,
        ?ProviderRateLimiter $rateLimiter = null
    ) {
        $this->rateLimiter = $rateLimiter ?? new ProviderRateLimiter();
    }

    public function providerKey(): string
    {
        return 'iana_rdap';
    }

    public function supportedIndicatorTypes(): array
    {
        return ['domain'];
    }

    public function capabilities(): array
    {
        return ['lookup'];
    }

    public function validateConfiguration(array $tenantConfig): bool
    {
        return true; // Public standards-based protocol
    }

    public function lookup(string $indicatorType, string $normalizedIndicator, array $context = []): NormalizedEnrichmentResult
    {
        $orgId = (int) ($context['organization_id'] ?? 0);
        $now = gmdate('Y-m-d H:i:s');
        $positiveTtl = (int) ($context['cache_ttl_seconds'] ?? self::DEFAULT_POSITIVE_TTL);
        $negativeTtl = (int) ($context['negative_cache_ttl_seconds'] ?? self::DEFAULT_NEGATIVE_TTL);

        $domain = self::normalizeAsciiDomain($normalizedIndicator);
        if ($domain === null) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'domain', strtolower(trim($normalizedIndicator)), 'rdap_domain',
                NormalizedEnrichmentResult::STATUS_BLOCKED_SENSITIVE,
                termsProfile: 'public_protocol',
                error: new ProviderError(ProviderError::SENSITIVE_DATA_BLOCKED, 'Internal, single-label, local, or invalid domain rejected before RDAP lookup.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL
            );
        }

        $cacheKey = NormalizedEnrichmentResult::buildCacheKey($this->providerKey(), self::ADAPTER_VERSION, 'domain', $domain);
        $labels = explode('.', $domain);
        $tld = end($labels);

        $bootstrap = $this->loadBootstrapMap();
        if ($bootstrap === null) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'domain', $domain, 'rdap_domain',
                NormalizedEnrichmentResult::STATUS_UNAVAILABLE,
                termsProfile: 'public_protocol',
                error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'IANA RDAP DNS bootstrap registry is currently unavailable.', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $serverBase = $this->selectServerForTld($bootstrap, $tld);
        if ($serverBase === null) {
            return new NormalizedEnrichmentResult(
                organizationId: $orgId,
                providerKey: $this->providerKey(),
                indicatorType: 'domain',
                indicatorNormalized: $domain,
                queryType: 'rdap_domain',
                status: NormalizedEnrichmentResult::STATUS_NOT_FOUND,
                providerResult: "No authoritative RDAP service listed in IANA bootstrap for .{$tld}",
                responseSummary: ['tld' => $tld, 'coverage' => false],
                fetchedAtUtc: $now,
                expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $negativeTtl),
                visibility: 'public_rdap_query',
                termsProfile: 'public_protocol',
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $parsedBase = parse_url($serverBase);
        $rdapHost = strtolower((string) ($parsedBase['host'] ?? ''));
        if (($parsedBase['scheme'] ?? '') !== 'https' || $rdapHost === '' || self::isInternalHost($rdapHost)) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'domain', $domain, 'rdap_domain',
                NormalizedEnrichmentResult::STATUS_UNAVAILABLE,
                termsProfile: 'public_protocol',
                error: new ProviderError(ProviderError::POLICY_BLOCKED, 'Resolved RDAP server URL failed HTTPS/host safety validation.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        // Conservative courtesy rate limit: 1 req / second per destination RDAP host
        $rate = $this->rateLimiter->acquire('rdap:' . $rdapHost, 1, 1000);
        if (!$rate['allowed']) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'domain', $domain, 'rdap_domain',
                NormalizedEnrichmentResult::STATUS_RATE_LIMITED,
                termsProfile: 'public_protocol',
                error: new ProviderError(ProviderError::RATE_LIMITED, 'RDAP courtesy rate limit active for host ' . $rdapHost . '.', $now, true, $rate['retry_after_seconds']),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey,
                observedResetAfterSeconds: $rate['retry_after_seconds']
            );
        }

        $url = rtrim($serverBase, '/') . '/domain/' . rawurlencode($domain);
        $resp = $this->http->request('GET', $url, ['Accept: application/rdap+json, application/json'], null, 0, [$rdapHost]);

        if ($resp['timed_out']) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'domain', $domain, 'rdap_domain',
                NormalizedEnrichmentResult::STATUS_TIMEOUT,
                termsProfile: 'public_protocol',
                error: new ProviderError(ProviderError::TIMEOUT, 'RDAP registry request timed out.', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        if ($resp['status'] === 404) {
            return new NormalizedEnrichmentResult(
                organizationId: $orgId,
                providerKey: $this->providerKey(),
                indicatorType: 'domain',
                indicatorNormalized: $domain,
                queryType: 'rdap_domain',
                status: NormalizedEnrichmentResult::STATUS_NOT_FOUND,
                providerResult: 'No RDAP registration record returned for domain',
                responseSummary: ['rdap_host' => $rdapHost, 'tld' => $tld, 'coverage' => true],
                rawResponseRef: hash('sha256', $resp['body'] !== '' ? $resp['body'] : '404:' . $domain),
                fetchedAtUtc: $now,
                expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $negativeTtl),
                visibility: 'public_rdap_query',
                termsProfile: 'public_protocol',
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        if (in_array($resp['status'], [429, 503], true)) {
            $retryAfter = isset($resp['headers']['retry-after']) ? max(1, (int) $resp['headers']['retry-after']) : 60;
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'domain', $domain, 'rdap_domain',
                NormalizedEnrichmentResult::STATUS_RATE_LIMITED,
                termsProfile: 'public_protocol',
                error: new ProviderError(ProviderError::RATE_LIMITED, 'RDAP registry rate-limited or temporarily unavailable (HTTP ' . $resp['status'] . ').', $now, true, $retryAfter),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey,
                observedResetAfterSeconds: $retryAfter
            );
        }

        if ($resp['status'] < 200 || $resp['status'] >= 300 || $resp['error'] !== null) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'domain', $domain, 'rdap_domain',
                NormalizedEnrichmentResult::STATUS_UNAVAILABLE,
                termsProfile: 'public_protocol',
                error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'RDAP registry unavailable (HTTP ' . $resp['status'] . ').', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded)) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'domain', $domain, 'rdap_domain',
                NormalizedEnrichmentResult::STATUS_INVALID_RESPONSE,
                termsProfile: 'public_protocol',
                error: new ProviderError(ProviderError::INVALID_RESPONSE, 'Invalid JSON returned by RDAP server.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $norm = $this->normalizeResponse($decoded, 'domain', $domain);
        $summary = $norm->responseSummary;
        $summary['rdap_server'] = $rdapHost;

        return new NormalizedEnrichmentResult(
            organizationId: $orgId,
            providerKey: $this->providerKey(),
            indicatorType: 'domain',
            indicatorNormalized: $domain,
            queryType: 'rdap_domain',
            status: $norm->status,
            providerResult: $norm->providerResult,
            providerReference: $norm->providerReference,
            responseSummary: $summary,
            rawResponseRef: hash('sha256', $resp['body']),
            fetchedAtUtc: $now,
            expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $positiveTtl),
            visibility: 'public_rdap_query',
            termsProfile: 'public_protocol',
            adapterVersion: self::ADAPTER_VERSION,
            attributionText: self::ATTRIBUTION,
            termsUrl: self::TERMS_URL,
            cacheKey: $cacheKey
        );
    }

    public function sync(?string $cursor, array $context = []): array
    {
        return ['records' => [], 'next_cursor' => null, 'error' => null];
    }

    public function healthCheck(array $tenantConfig): bool
    {
        return $this->loadBootstrapMap() !== null;
    }

    public function normalizeResponse(array $rawResponse, string $indicatorType, string $normalizedIndicator): NormalizedEnrichmentResult
    {
        $events = [];
        foreach ((array) ($rawResponse['events'] ?? []) as $ev) {
            if (!is_array($ev)) {
                continue;
            }
            $action = strtolower((string) ($ev['eventAction'] ?? ''));
            $date = (string) ($ev['eventDate'] ?? '');
            if (in_array($action, ['registration', 'expiration', 'last changed', 'last update of rdap database'], true) && $date !== '') {
                $events[$action] = $date;
            }
        }

        $nameservers = [];
        foreach ((array) ($rawResponse['nameservers'] ?? []) as $ns) {
            if (is_array($ns) && !empty($ns['ldhName'])) {
                $nameservers[] = strtolower((string) $ns['ldhName']);
            }
        }

        $statusCodes = [];
        foreach ((array) ($rawResponse['status'] ?? []) as $s) {
            if (is_string($s) && $s !== '') {
                $statusCodes[] = $s;
            }
        }

        // Extract registrar organization name ONLY; intentionally strip registrant/admin/tech PII
        // (personal names, email addresses, telephone numbers, postal addresses).
        $registrar = null;
        $entityRoles = [];
        foreach ((array) ($rawResponse['entities'] ?? []) as $ent) {
            if (!is_array($ent)) {
                continue;
            }
            $roles = array_map('strtolower', array_filter((array) ($ent['roles'] ?? []), 'is_string'));
            foreach ($roles as $r) {
                $entityRoles[] = $r;
            }
            if (in_array('registrar', $roles, true) && $registrar === null) {
                $registrar = self::extractRegistrarName($ent);
            }
        }

        $regDate = $events['registration'] ?? null;
        $summaryText = 'RDAP registration record retrieved';
        if ($registrar !== null && $regDate !== null) {
            $summaryText = sprintf('Registrar: %s (registered %s)', $registrar, substr($regDate, 0, 10));
        } elseif ($registrar !== null) {
            $summaryText = 'Registrar: ' . $registrar;
        } elseif ($regDate !== null) {
            $summaryText = 'Registered: ' . substr($regDate, 0, 10);
        }

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'rdap_domain',
            status: NormalizedEnrichmentResult::STATUS_MATCH,
            providerResult: $summaryText,
            providerReference: isset($rawResponse['handle']) ? (string) $rawResponse['handle'] : $normalizedIndicator,
            responseSummary: [
                'ldh_name' => $rawResponse['ldhName'] ?? $normalizedIndicator,
                'registrar' => $registrar,
                'registered_at' => $events['registration'] ?? null,
                'expires_at' => $events['expiration'] ?? null,
                'last_changed_at' => $events['last changed'] ?? null,
                'nameservers' => array_values(array_unique($nameservers)),
                'status' => array_values(array_unique($statusCodes)),
                'entity_roles_redacted' => array_values(array_unique($entityRoles)),
                'pii_policy' => 'Registrant personal contact details, emails, phone numbers, and postal addresses are stripped by policy.',
                'dnssec_signed' => isset($rawResponse['secureDNS']['delegationSigned']) ? (bool) $rawResponse['secureDNS']['delegationSigned'] : null,
            ],
            adapterVersion: self::ADAPTER_VERSION,
            attributionText: self::ATTRIBUTION,
            termsUrl: self::TERMS_URL
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        return [
            'remaining' => null,
            'limit' => null,
            'reset_after_seconds' => isset($responseHeaders['retry-after']) ? (int) $responseHeaders['retry-after'] : null,
        ];
    }

    /** @return array<string, list<string>>|null */
    public function loadBootstrapMap(): ?array
    {
        $now = time();
        if ($this->bootstrapMap !== null && ($now - $this->bootstrapFetchedAt) < self::BOOTSTRAP_TTL) {
            return $this->bootstrapMap;
        }

        $resp = $this->http->request('GET', self::BOOTSTRAP_URL, ['Accept: application/json'], null, 1, ['data.iana.org']);
        if ($resp['status'] >= 200 && $resp['status'] < 300 && $resp['error'] === null) {
            $decoded = json_decode($resp['body'], true);
            if (is_array($decoded) && isset($decoded['services']) && is_array($decoded['services'])) {
                $map = [];
                foreach ($decoded['services'] as $service) {
                    if (!is_array($service) || count($service) < 2) {
                        continue;
                    }
                    $tlds = is_array($service[0]) ? $service[0] : [];
                    $urls = array_values(array_filter(is_array($service[1]) ? $service[1] : [], static fn ($u): bool => is_string($u) && str_starts_with(strtolower($u), 'https://')));
                    if ($urls === []) {
                        continue;
                    }
                    foreach ($tlds as $tld) {
                        if (is_string($tld) && $tld !== '') {
                            $map[strtolower($tld)] = $urls;
                        }
                    }
                }
                if ($map !== []) {
                    $this->bootstrapMap = $map;
                    $this->bootstrapFetchedAt = $now;
                    return $this->bootstrapMap;
                }
            }
        }

        // Stale-on-error fallback up to 7 days
        if ($this->bootstrapMap !== null && ($now - $this->bootstrapFetchedAt) < self::BOOTSTRAP_STALE_MAX) {
            return $this->bootstrapMap;
        }

        return null;
    }

    /** @param array<string, list<string>> $bootstrapMap */
    private function selectServerForTld(array $bootstrapMap, string $tld): ?string
    {
        $urls = $bootstrapMap[strtolower($tld)] ?? null;
        if ($urls === null || $urls === []) {
            return null;
        }
        return $urls[0];
    }

    public static function normalizeAsciiDomain(string $input): ?string
    {
        $d = rtrim(strtolower(trim($input)), '.');
        if ($d === '' || str_contains($d, '/') || str_contains($d, ' ') || str_contains($d, ':')) {
            return null;
        }
        if (filter_var($d, FILTER_VALIDATE_IP) !== false) {
            return null;
        }
        if (function_exists('idn_to_ascii') && preg_match('/[^\x20-\x7E]/', $d) === 1) {
            $ascii = idn_to_ascii($d, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
            if ($ascii === false) {
                return null;
            }
            $d = strtolower($ascii);
        }
        if (!str_contains($d, '.') || self::isInternalHost($d)) {
            return null;
        }
        if (preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/', $d) !== 1) {
            return null;
        }
        return $d;
    }

    private static function isInternalHost(string $host): bool
    {
        $h = strtolower(rtrim($host, '.'));
        if (SsrfGuard::isForbiddenHostname($h)) {
            return true;
        }
        foreach (['.corp', '.intranet', '.invalid', '.test', '.example'] as $suffix) {
            if (str_ends_with($h, $suffix)) {
                return true;
            }
        }
        return false;
    }

    /** @param array<string, mixed> $entity */
    private static function extractRegistrarName(array $entity): ?string
    {
        $vcard = $entity['vcardArray'][1] ?? null;
        if (!is_array($vcard)) {
            return null;
        }
        foreach ($vcard as $prop) {
            if (is_array($prop) && ($prop[0] ?? '') === 'fn' && isset($prop[3]) && is_string($prop[3])) {
                return mb_substr(trim($prop[3]), 0, 160);
            }
        }
        return null;
    }
}
