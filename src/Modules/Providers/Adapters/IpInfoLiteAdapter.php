<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;
use ThreatSuite\Modules\URLScope\SsrfGuard;

/**
 * IPinfo Lite API adapter — country, continent, and basic ASN context only (CC BY-SA 4.0).
 * Not an abuse reputation verdict. Rejects private, loopback, link-local, multicast, and IPv4-mapped non-global IPs.
 */
final class IpInfoLiteAdapter implements ProviderAdapterInterface
{
    public const ADAPTER_VERSION = '2.0.0';
    public const BASE_URL = 'https://api.ipinfo.io/lite/';
    public const ALLOWED_HOSTS = ['api.ipinfo.io'];
    public const ATTRIBUTION = 'IP address data powered by IPinfo Lite (https://ipinfo.io/lite, CC BY-SA 4.0).';
    public const TERMS_URL = 'https://ipinfo.io/lite';
    public const LIMITATION_NOTE = 'Provides country/continent/ASN network context only; does not represent abuse reputation.';

    public function __construct(private readonly HttpTransport $http)
    {
    }

    public function providerKey(): string
    {
        return 'ipinfo_lite';
    }

    public function supportedIndicatorTypes(): array
    {
        return ['ipv4', 'ipv6'];
    }

    public function capabilities(): array
    {
        return ['lookup'];
    }

    public function validateConfiguration(array $tenantConfig): bool
    {
        return !empty($tenantConfig['api_key']);
    }

    public function lookup(string $indicatorType, string $normalizedIndicator, array $context = []): NormalizedEnrichmentResult
    {
        $orgId = (int) ($context['organization_id'] ?? 0);
        $token = (string) ($context['api_key'] ?? '');
        $ttl = (int) ($context['cache_ttl_seconds'] ?? 86400);
        $now = gmdate('Y-m-d H:i:s');
        $cacheKey = NormalizedEnrichmentResult::buildCacheKey($this->providerKey(), self::ADAPTER_VERSION, $indicatorType, $normalizedIndicator);

        if (!self::isPublicGlobalIp($normalizedIndicator)) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn',
                NormalizedEnrichmentResult::STATUS_BLOCKED_SENSITIVE,
                termsProfile: 'cc_by_sa_4_0_with_attribution',
                error: new ProviderError(ProviderError::SENSITIVE_DATA_BLOCKED, 'Private, loopback, link-local, multicast, or non-global IP blocked from external lookup.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        if ($token === '') {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn',
                NormalizedEnrichmentResult::STATUS_AUTH_ERROR,
                termsProfile: 'cc_by_sa_4_0_with_attribution',
                error: new ProviderError(ProviderError::AUTH_FAILED, 'IPinfo Lite API token is not configured.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        // Token passed via query param per IPinfo Lite spec; never logged or returned in errors/metadata.
        $url = self::BASE_URL . rawurlencode($normalizedIndicator) . '?token=' . rawurlencode($token);
        $resp = $this->http->request('GET', $url, [
            'Accept: application/json',
        ], null, 1, self::ALLOWED_HOSTS);

        if ($resp['timed_out']) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn',
                NormalizedEnrichmentResult::STATUS_TIMEOUT,
                termsProfile: 'cc_by_sa_4_0_with_attribution',
                error: new ProviderError(ProviderError::TIMEOUT, 'IPinfo Lite request timed out.', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }
        if ($resp['status'] === 401 || $resp['status'] === 403) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn',
                NormalizedEnrichmentResult::STATUS_AUTH_ERROR,
                termsProfile: 'cc_by_sa_4_0_with_attribution',
                error: new ProviderError(ProviderError::AUTH_FAILED, 'IPinfo Lite token rejected.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }
        if ($resp['status'] === 404) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn',
                NormalizedEnrichmentResult::STATUS_NOT_FOUND,
                providerResult: 'No IPinfo Lite record returned for this IP',
                providerReference: $normalizedIndicator,
                responseSummary: ['limitation' => self::LIMITATION_NOTE],
                fetchedAtUtc: $now,
                expiresAtUtc: gmdate('Y-m-d H:i:s', time() + 3600),
                visibility: 'private_api_query',
                termsProfile: 'cc_by_sa_4_0_with_attribution',
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }
        if ($resp['status'] === 429) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn',
                NormalizedEnrichmentResult::STATUS_RATE_LIMITED,
                termsProfile: 'cc_by_sa_4_0_with_attribution',
                error: new ProviderError(ProviderError::RATE_LIMITED, 'IPinfo Lite rate limit exceeded.', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }
        if ($resp['status'] < 200 || $resp['status'] >= 300 || $resp['error'] !== null) {
            $safeErr = $resp['error'] !== null ? str_replace($token, '[REDACTED]', $resp['error']) : 'IPinfo Lite unavailable (HTTP ' . $resp['status'] . ').';
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn',
                NormalizedEnrichmentResult::STATUS_UNAVAILABLE,
                termsProfile: 'cc_by_sa_4_0_with_attribution',
                error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, $safeErr, $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded)) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn',
                NormalizedEnrichmentResult::STATUS_INVALID_RESPONSE,
                termsProfile: 'cc_by_sa_4_0_with_attribution',
                error: new ProviderError(ProviderError::INVALID_RESPONSE, 'Invalid IPinfo Lite JSON response.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $norm = $this->normalizeResponse($decoded, $indicatorType, $normalizedIndicator);
        return new NormalizedEnrichmentResult(
            organizationId: $orgId,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'ip_geo_asn',
            status: $norm->status,
            providerResult: $norm->providerResult,
            providerConfidence: null,
            providerReference: $normalizedIndicator,
            responseSummary: $norm->responseSummary,
            rawResponseRef: hash('sha256', $resp['body']),
            fetchedAtUtc: $now,
            expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $ttl),
            visibility: 'private_api_query',
            termsProfile: 'cc_by_sa_4_0_with_attribution',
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
        if (!$this->validateConfiguration($tenantConfig)) {
            return false;
        }
        $res = $this->lookup('ipv4', '8.8.8.8', ['api_key' => $tenantConfig['api_key'], 'organization_id' => 0]);
        return $res->isPositiveMatch();
    }

    public function normalizeResponse(array $rawResponse, string $indicatorType, string $normalizedIndicator): NormalizedEnrichmentResult
    {
        // Strictly map ONLY documented IPinfo Lite fields (do not fabricate legacy full-plan fields).
        $ip = isset($rawResponse['ip']) ? (string) $rawResponse['ip'] : $normalizedIndicator;
        $asn = isset($rawResponse['asn']) ? (string) $rawResponse['asn'] : null;
        $asName = isset($rawResponse['as_name']) ? (string) $rawResponse['as_name'] : null;
        $asDomain = isset($rawResponse['as_domain']) ? (string) $rawResponse['as_domain'] : null;
        $countryCode = isset($rawResponse['country_code']) ? (string) $rawResponse['country_code'] : null;
        $country = isset($rawResponse['country']) ? (string) $rawResponse['country'] : null;
        $continentCode = isset($rawResponse['continent_code']) ? (string) $rawResponse['continent_code'] : null;
        $continent = isset($rawResponse['continent']) ? (string) $rawResponse['continent'] : null;

        $displayAs = $asName ?? $asn ?? 'Unknown ASN';
        $displayCountry = $country ?? $countryCode ?? 'Unknown';

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'ip_geo_asn',
            status: NormalizedEnrichmentResult::STATUS_MATCH,
            providerResult: sprintf('Network context: %s (%s)', $displayAs, $displayCountry),
            responseSummary: [
                'ip' => $ip,
                'asn' => $asn,
                'as_name' => $asName,
                'as_domain' => $asDomain,
                'country_code' => $countryCode,
                'country' => $country,
                'continent_code' => $continentCode,
                'continent' => $continent,
                'limitation' => self::LIMITATION_NOTE,
            ],
            adapterVersion: self::ADAPTER_VERSION,
            attributionText: self::ATTRIBUTION,
            termsUrl: self::TERMS_URL
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        return ['remaining' => null, 'limit' => null, 'reset_after_seconds' => null];
    }

    public static function isPublicGlobalIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        return !SsrfGuard::isForbiddenIp($ip);
    }
}
