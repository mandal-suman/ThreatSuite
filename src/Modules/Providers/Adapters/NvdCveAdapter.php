<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;

/**
 * NIST NVD CVE API 2.0 adapter (unauthenticated by default).
 * Enforces hard global rolling limiter: max 5 requests per 30 seconds (no API key).
 * Always surfaces mandatory NVD non-endorsement notice.
 */
final class NvdCveAdapter implements ProviderAdapterInterface
{
    public const ADAPTER_VERSION = '2.0.0';
    public const BASE_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
    public const ALLOWED_HOSTS = ['services.nvd.nist.gov'];
    public const ATTRIBUTION = 'This product uses data from the NVD API but is not endorsed or certified by the NVD.';
    public const TERMS_URL = 'https://nvd.nist.gov/developers/start-here';
    public const GLOBAL_RATE_MAX = 5;
    public const GLOBAL_RATE_WINDOW_MS = 30000;

    private readonly ProviderRateLimiter $rateLimiter;

    public function __construct(
        private readonly HttpTransport $http,
        ?ProviderRateLimiter $rateLimiter = null
    ) {
        $this->rateLimiter = $rateLimiter ?? new ProviderRateLimiter();
    }

    public function providerKey(): string
    {
        return 'nvd_cve';
    }

    public function supportedIndicatorTypes(): array
    {
        return ['cve'];
    }

    public function capabilities(): array
    {
        return ['lookup'];
    }

    public function validateConfiguration(array $tenantConfig): bool
    {
        return true; // Unauthenticated by default; no shared tenant key allowed.
    }

    public function lookup(string $indicatorType, string $normalizedIndicator, array $context = []): NormalizedEnrichmentResult
    {
        $orgId = (int) ($context['organization_id'] ?? 0);
        $now = gmdate('Y-m-d H:i:s');
        $cve = strtoupper(trim($normalizedIndicator));
        $ttl = (int) ($context['cache_ttl_seconds'] ?? 86400);
        $negativeTtl = (int) ($context['negative_cache_ttl_seconds'] ?? 21600);
        $cacheKey = NormalizedEnrichmentResult::buildCacheKey($this->providerKey(), self::ADAPTER_VERSION, 'cve', $cve);

        if (!FirstEpssAdapter::isValidCveId($cve)) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'cve', $cve, 'nvd_cve_lookup',
                NormalizedEnrichmentResult::STATUS_ERROR,
                termsProfile: 'public_government_data',
                error: new ProviderError(ProviderError::INVALID_INDICATOR, 'Invalid CVE identifier format (expected CVE-YYYY-NNNN+).', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        // Enforce NVD unauthenticated rate limit: 5 requests / rolling 30 seconds globally
        $rate = $this->rateLimiter->acquire('nvd_cve:global', self::GLOBAL_RATE_MAX, self::GLOBAL_RATE_WINDOW_MS);
        if (!$rate['allowed']) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'cve', $cve, 'nvd_cve_lookup',
                NormalizedEnrichmentResult::STATUS_RATE_LIMITED,
                termsProfile: 'public_government_data',
                error: new ProviderError(
                    ProviderError::RATE_LIMITED,
                    'NVD global no-key rate limit reached (5 requests per rolling 30 seconds). Retry after ' . $rate['retry_after_seconds'] . 's.',
                    $now,
                    true,
                    $rate['retry_after_seconds']
                ),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey,
                observedLimit: self::GLOBAL_RATE_MAX,
                observedResetAfterSeconds: $rate['retry_after_seconds']
            );
        }

        $url = self::BASE_URL . '?' . http_build_query(['cveId' => $cve]);
        $resp = $this->http->request('GET', $url, ['Accept: application/json'], null, 0, self::ALLOWED_HOSTS);

        if ($resp['timed_out']) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'cve', $cve, 'nvd_cve_lookup',
                NormalizedEnrichmentResult::STATUS_TIMEOUT,
                termsProfile: 'public_government_data',
                error: new ProviderError(ProviderError::TIMEOUT, 'NIST NVD API request timed out.', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }
        if (in_array($resp['status'], [403, 429], true)) {
            $retryAfter = isset($resp['headers']['retry-after']) ? max(1, (int) $resp['headers']['retry-after']) : 30;
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'cve', $cve, 'nvd_cve_lookup',
                NormalizedEnrichmentResult::STATUS_RATE_LIMITED,
                termsProfile: 'public_government_data',
                error: new ProviderError(ProviderError::RATE_LIMITED, 'NIST NVD rate limited request (HTTP ' . $resp['status'] . ').', $now, true, $retryAfter),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey,
                observedResetAfterSeconds: $retryAfter
            );
        }
        if ($resp['status'] < 200 || $resp['status'] >= 300 || $resp['error'] !== null) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'cve', $cve, 'nvd_cve_lookup',
                NormalizedEnrichmentResult::STATUS_UNAVAILABLE,
                termsProfile: 'public_government_data',
                error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'NIST NVD API unavailable (HTTP ' . $resp['status'] . ').', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded) || !isset($decoded['vulnerabilities']) || !is_array($decoded['vulnerabilities'])) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'cve', $cve, 'nvd_cve_lookup',
                NormalizedEnrichmentResult::STATUS_INVALID_RESPONSE,
                termsProfile: 'public_government_data',
                error: new ProviderError(ProviderError::INVALID_RESPONSE, 'Invalid JSON response from NIST NVD API 2.0.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $norm = $this->normalizeResponse($decoded, 'cve', $cve);
        $cacheTtl = $norm->isPositiveMatch() ? $ttl : $negativeTtl;

        return new NormalizedEnrichmentResult(
            organizationId: $orgId,
            providerKey: $this->providerKey(),
            indicatorType: 'cve',
            indicatorNormalized: $cve,
            queryType: 'nvd_cve_lookup',
            status: $norm->status,
            providerResult: $norm->providerResult,
            providerReference: $norm->providerReference,
            responseSummary: $norm->responseSummary,
            rawResponseRef: hash('sha256', $resp['body']),
            fetchedAtUtc: $now,
            expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $cacheTtl),
            visibility: 'public_api_query',
            termsProfile: 'public_government_data',
            adapterVersion: self::ADAPTER_VERSION,
            attributionText: self::ATTRIBUTION,
            termsUrl: self::TERMS_URL,
            cacheKey: $cacheKey,
            observedLimit: self::GLOBAL_RATE_MAX
        );
    }

    public function sync(?string $cursor, array $context = []): array
    {
        return ['records' => [], 'next_cursor' => null, 'error' => null];
    }

    public function healthCheck(array $tenantConfig): bool
    {
        $res = $this->lookup('cve', 'CVE-2021-44228', ['organization_id' => 0]);
        return $res->isPositiveMatch() || $res->isNegativeNoMatch();
    }

    public function normalizeResponse(array $rawResponse, string $indicatorType, string $normalizedIndicator): NormalizedEnrichmentResult
    {
        $vulns = is_array($rawResponse['vulnerabilities'] ?? null) ? $rawResponse['vulnerabilities'] : [];
        $cveObj = is_array($vulns[0]['cve'] ?? null) ? $vulns[0]['cve'] : null;

        if ($cveObj === null) {
            return new NormalizedEnrichmentResult(
                organizationId: 0,
                providerKey: $this->providerKey(),
                indicatorType: 'cve',
                indicatorNormalized: $normalizedIndicator,
                queryType: 'nvd_cve_lookup',
                status: NormalizedEnrichmentResult::STATUS_NOT_FOUND,
                providerResult: 'No NVD CVE record found for ' . $normalizedIndicator . ' (absence does not mean safe)',
                providerReference: $normalizedIndicator,
                responseSummary: [
                    'cve_id' => $normalizedIndicator,
                    'nvd_disclaimer' => self::ATTRIBUTION,
                ],
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL
            );
        }

        $description = '';
        foreach ((array) ($cveObj['descriptions'] ?? []) as $d) {
            if (is_array($d) && ($d['lang'] ?? '') === 'en') {
                $description = (string) ($d['value'] ?? '');
                break;
            }
        }

        // Preserve original CVSS metric versions and vectors without cross-version conversion.
        $cvssMetrics = [];
        foreach ((array) ($cveObj['metrics'] ?? []) as $metricKey => $metricList) {
            if (!is_array($metricList)) {
                continue;
            }
            foreach ($metricList as $entry) {
                if (!is_array($entry) || !is_array($entry['cvssData'] ?? null)) {
                    continue;
                }
                $cd = $entry['cvssData'];
                $cvssMetrics[] = [
                    'metric_family' => (string) $metricKey,
                    'source' => isset($entry['source']) ? (string) $entry['source'] : null,
                    'type' => isset($entry['type']) ? (string) $entry['type'] : null,
                    'version' => isset($cd['version']) ? (string) $cd['version'] : null,
                    'vector_string' => isset($cd['vectorString']) ? (string) $cd['vectorString'] : null,
                    'base_score' => $cd['baseScore'] ?? null,
                    'base_severity' => $cd['baseSeverity'] ?? ($entry['baseSeverity'] ?? null),
                ];
            }
        }

        $cwes = [];
        foreach ((array) ($cveObj['weaknesses'] ?? []) as $w) {
            foreach ((array) ($w['description'] ?? []) as $wd) {
                if (is_array($wd) && !empty($wd['value'])) {
                    $cwes[] = (string) $wd['value'];
                }
            }
        }

        $references = [];
        foreach (array_slice((array) ($cveObj['references'] ?? []), 0, 20) as $ref) {
            if (is_array($ref) && !empty($ref['url'])) {
                $references[] = [
                    'url' => (string) $ref['url'],
                    'source' => isset($ref['source']) ? (string) $ref['source'] : null,
                    'tags' => array_values(array_filter((array) ($ref['tags'] ?? []), 'is_string')),
                ];
            }
        }

        $cpes = [];
        foreach (array_slice((array) ($cveObj['configurations'] ?? []), 0, 10) as $cfg) {
            foreach (array_slice((array) ($cfg['nodes'] ?? []), 0, 10) as $node) {
                foreach (array_slice((array) ($node['cpeMatch'] ?? []), 0, 20) as $match) {
                    if (is_array($match) && !empty($match['criteria'])) {
                        $cpes[] = (string) $match['criteria'];
                    }
                }
            }
        }

        $headline = (string) ($cveObj['id'] ?? $normalizedIndicator);
        if ($cvssMetrics !== []) {
            $first = $cvssMetrics[0];
            $headline .= sprintf(' — CVSS v%s: %s (%s)', $first['version'] ?? '?', $first['base_score'] ?? '?', $first['base_severity'] ?? 'unrated');
        }

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: 'cve',
            indicatorNormalized: $normalizedIndicator,
            queryType: 'nvd_cve_lookup',
            status: NormalizedEnrichmentResult::STATUS_MATCH,
            providerResult: $headline,
            providerReference: (string) ($cveObj['id'] ?? $normalizedIndicator),
            responseSummary: [
                'cve_id' => (string) ($cveObj['id'] ?? $normalizedIndicator),
                'published' => $cveObj['published'] ?? null,
                'last_modified' => $cveObj['lastModified'] ?? null,
                'vuln_status' => $cveObj['vulnStatus'] ?? null,
                'description' => mb_substr($description, 0, 1500),
                'cvss_metrics' => $cvssMetrics,
                'cwes' => array_values(array_unique($cwes)),
                'cpes' => array_values(array_unique($cpes)),
                'references' => $references,
                'nvd_disclaimer' => self::ATTRIBUTION,
                'applicability_note' => 'NVD record does not prove the affected product/version exists in the investigated environment.',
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
            'limit' => self::GLOBAL_RATE_MAX,
            'reset_after_seconds' => isset($responseHeaders['retry-after']) ? (int) $responseHeaders['retry-after'] : null,
        ];
    }
}
