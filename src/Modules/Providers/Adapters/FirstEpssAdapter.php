<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;

/**
 * FIRST EPSS API adapter (public, no registration).
 * Provides daily estimated exploitation-likelihood probability and percentile for a CVE.
 * NOT an IOC reputation score or "probability this organization will be exploited".
 */
final class FirstEpssAdapter implements ProviderAdapterInterface
{
    public const ADAPTER_VERSION = '2.0.0';
    public const BASE_URL = 'https://api.first.org/data/v1/epss';
    public const ALLOWED_HOSTS = ['api.first.org'];
    public const ATTRIBUTION = 'Exploit Prediction Scoring System (EPSS) data provided by FIRST (https://www.first.org/epss/).';
    public const TERMS_URL = 'https://www.first.org/epss/data';
    public const LIMITATION_NOTE = 'EPSS estimates the probability that exploitation activity will be observed in the wild within 30 days; it is not an IOC reputation score or organization-specific compromise probability.';

    public function __construct(private readonly HttpTransport $http)
    {
    }

    public function providerKey(): string
    {
        return 'first_epss';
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
        return true;
    }

    public function lookup(string $indicatorType, string $normalizedIndicator, array $context = []): NormalizedEnrichmentResult
    {
        $orgId = (int) ($context['organization_id'] ?? 0);
        $now = gmdate('Y-m-d H:i:s');
        $cve = strtoupper(trim($normalizedIndicator));
        $ttl = (int) ($context['cache_ttl_seconds'] ?? 86400);
        $negativeTtl = (int) ($context['negative_cache_ttl_seconds'] ?? 21600);
        $cacheKey = NormalizedEnrichmentResult::buildCacheKey($this->providerKey(), self::ADAPTER_VERSION, 'cve', $cve);

        if (!self::isValidCveId($cve)) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'cve', $cve, 'epss_lookup',
                NormalizedEnrichmentResult::STATUS_ERROR,
                termsProfile: 'public_with_attribution',
                error: new ProviderError(ProviderError::INVALID_INDICATOR, 'Invalid CVE identifier format (expected CVE-YYYY-NNNN+).', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $url = self::BASE_URL . '?' . http_build_query(['cve' => $cve]);
        $resp = $this->http->request('GET', $url, ['Accept: application/json'], null, 1, self::ALLOWED_HOSTS);

        if ($resp['timed_out']) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'cve', $cve, 'epss_lookup',
                NormalizedEnrichmentResult::STATUS_TIMEOUT,
                termsProfile: 'public_with_attribution',
                error: new ProviderError(ProviderError::TIMEOUT, 'FIRST EPSS API request timed out.', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }
        if ($resp['status'] === 429) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'cve', $cve, 'epss_lookup',
                NormalizedEnrichmentResult::STATUS_RATE_LIMITED,
                termsProfile: 'public_with_attribution',
                error: new ProviderError(ProviderError::RATE_LIMITED, 'FIRST EPSS API rate limited the request.', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }
        if ($resp['status'] < 200 || $resp['status'] >= 300 || $resp['error'] !== null) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'cve', $cve, 'epss_lookup',
                NormalizedEnrichmentResult::STATUS_UNAVAILABLE,
                termsProfile: 'public_with_attribution',
                error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'FIRST EPSS API unavailable (HTTP ' . $resp['status'] . ').', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded) || !isset($decoded['data']) || !is_array($decoded['data'])) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'cve', $cve, 'epss_lookup',
                NormalizedEnrichmentResult::STATUS_INVALID_RESPONSE,
                termsProfile: 'public_with_attribution',
                error: new ProviderError(ProviderError::INVALID_RESPONSE, 'Invalid JSON response from FIRST EPSS API.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $norm = $this->normalizeResponse($decoded, 'cve', $cve);
        $cacheTtl = $norm->isPositiveMatch() ? $ttl : $negativeTtl;
        $scoreDate = (string) ($norm->responseSummary['score_date'] ?? '');
        $datedCacheKey = $scoreDate !== ''
            ? NormalizedEnrichmentResult::buildCacheKey($this->providerKey(), self::ADAPTER_VERSION, 'cve', $cve . '@' . $scoreDate)
            : $cacheKey;

        return new NormalizedEnrichmentResult(
            organizationId: $orgId,
            providerKey: $this->providerKey(),
            indicatorType: 'cve',
            indicatorNormalized: $cve,
            queryType: 'epss_lookup',
            status: $norm->status,
            providerResult: $norm->providerResult,
            providerConfidence: null,
            providerReference: $cve,
            responseSummary: $norm->responseSummary,
            rawResponseRef: hash('sha256', $resp['body']),
            fetchedAtUtc: $now,
            expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $cacheTtl),
            visibility: 'public_api_query',
            termsProfile: 'public_with_attribution',
            adapterVersion: self::ADAPTER_VERSION,
            attributionText: self::ATTRIBUTION,
            termsUrl: self::TERMS_URL,
            cacheKey: $datedCacheKey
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
        $rows = is_array($rawResponse['data'] ?? null) ? $rawResponse['data'] : [];
        $first = $rows[0] ?? null;

        if (!is_array($first) || !isset($first['epss'])) {
            return new NormalizedEnrichmentResult(
                organizationId: 0,
                providerKey: $this->providerKey(),
                indicatorType: 'cve',
                indicatorNormalized: $normalizedIndicator,
                queryType: 'epss_lookup',
                status: NormalizedEnrichmentResult::STATUS_NOT_FOUND,
                providerResult: 'No EPSS score available for ' . $normalizedIndicator . ' (absence does not mean safe)',
                providerReference: $normalizedIndicator,
                responseSummary: ['cve' => $normalizedIndicator, 'limitation' => self::LIMITATION_NOTE],
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL
            );
        }

        $epss = (float) $first['epss'];
        $percentile = isset($first['percentile']) ? (float) $first['percentile'] : null;
        $scoreDate = isset($first['date']) ? (string) $first['date'] : null;

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: 'cve',
            indicatorNormalized: $normalizedIndicator,
            queryType: 'epss_lookup',
            status: NormalizedEnrichmentResult::STATUS_MATCH,
            providerResult: sprintf(
                'EPSS likelihood: %.2f%% (percentile: %s, date: %s)',
                $epss * 100,
                $percentile !== null ? sprintf('%.2f%%', $percentile * 100) : 'n/a',
                $scoreDate ?? 'unknown'
            ),
            providerReference: (string) ($first['cve'] ?? $normalizedIndicator),
            responseSummary: [
                'cve' => (string) ($first['cve'] ?? $normalizedIndicator),
                'epss' => $epss,
                'percentile' => $percentile,
                'score_date' => $scoreDate,
                'interpretation' => 'Estimated 30-day observed exploitation likelihood — NOT an IOC reputation score.',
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

    public static function isValidCveId(string $cve): bool
    {
        return preg_match('/^CVE-\d{4}-\d{4,}$/', strtoupper(trim($cve))) === 1;
    }
}
