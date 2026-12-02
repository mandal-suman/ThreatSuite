<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;

final class UrlhausAdapter implements ProviderAdapterInterface
{
    public function __construct(private readonly HttpTransport $http)
    {
    }

    public function providerKey(): string
    {
        return 'urlhaus';
    }

    public function supportedIndicatorTypes(): array
    {
        return ['url', 'domain', 'ipv4', 'ipv6'];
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
        $apiKey = (string) ($context['api_key'] ?? '');
        $ttl = (int) ($context['cache_ttl_seconds'] ?? 1800);
        $now = gmdate('Y-m-d H:i:s');

        if ($apiKey === '') {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'urlhaus_lookup', 'error', termsProfile: 'noncommercial_review_required', error: new ProviderError(ProviderError::AUTH_FAILED, 'URLhaus Auth-Key is not configured.', $now));
        }

        $isUrl = $indicatorType === 'url';
        $endpoint = $isUrl ? 'https://urlhaus-api.abuse.ch/v1/url/' : 'https://urlhaus-api.abuse.ch/v1/host/';
        $body = http_build_query([$isUrl ? 'url' : 'host' => $normalizedIndicator]);

        $resp = $this->http->request('POST', $endpoint, [
            'Auth-Key: ' . $apiKey,
            'Content-Type: application/x-www-form-urlencoded',
            'Accept: application/json',
        ], $body);

        if ($resp['timed_out']) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'urlhaus_lookup', 'timeout', termsProfile: 'noncommercial_review_required', error: new ProviderError(ProviderError::TIMEOUT, 'URLhaus request timed out.', $now, true));
        }
        if ($resp['status'] === 401 || $resp['status'] === 403) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'urlhaus_lookup', 'error', termsProfile: 'noncommercial_review_required', error: new ProviderError(ProviderError::AUTH_FAILED, 'URLhaus Auth-Key rejected.', $now));
        }
        if ($resp['status'] === 429) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'urlhaus_lookup', 'rate_limited', termsProfile: 'noncommercial_review_required', error: new ProviderError(ProviderError::RATE_LIMITED, 'URLhaus rate limit reached.', $now, true));
        }
        if ($resp['status'] < 200 || $resp['status'] >= 300 || $resp['error'] !== null) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'urlhaus_lookup', 'error', termsProfile: 'noncommercial_review_required', error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'URLhaus unavailable (HTTP ' . $resp['status'] . ').', $now, true));
        }

        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded)) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'urlhaus_lookup', 'error', termsProfile: 'noncommercial_review_required', error: new ProviderError(ProviderError::UNKNOWN_PROVIDER_ERROR, 'Invalid JSON response from URLhaus.', $now));
        }

        $norm = $this->normalizeResponse($decoded, $indicatorType, $normalizedIndicator);
        return new NormalizedEnrichmentResult(
            organizationId: $orgId,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: $isUrl ? 'url_lookup' : 'host_lookup',
            status: $norm->status,
            providerResult: $norm->providerResult,
            providerConfidence: $norm->providerConfidence,
            providerReference: $norm->providerReference,
            responseSummary: $norm->responseSummary,
            rawResponseRef: hash('sha256', $resp['body']),
            fetchedAtUtc: $now,
            expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $ttl),
            visibility: 'submitted_indicator_lookup',
            termsProfile: 'noncommercial_review_required'
        );
    }

    public function sync(?string $cursor, array $context = []): array
    {
        return ['records' => [], 'next_cursor' => null, 'error' => null];
    }

    public function healthCheck(array $tenantConfig): bool
    {
        return $this->validateConfiguration($tenantConfig);
    }

    public function normalizeResponse(array $rawResponse, string $indicatorType, string $normalizedIndicator): NormalizedEnrichmentResult
    {
        $qStatus = strtolower((string) ($rawResponse['query_status'] ?? 'no_results'));
        $isHit = $qStatus === 'ok';
        $threat = (string) ($rawResponse['threat'] ?? 'malware_distribution');
        $urlCount = (int) ($rawResponse['url_count'] ?? ($isHit ? 1 : 0));
        $statusText = $isHit
            ? sprintf('URLhaus match (%s; %d associated URL(s))', $threat, max(1, $urlCount))
            : 'No match found in URLhaus dataset';

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'urlhaus_lookup',
            status: $isHit ? 'success' : 'no_match',
            providerResult: $statusText,
            providerConfidence: $isHit ? 85 : null,
            providerReference: isset($rawResponse['id']) ? (string) $rawResponse['id'] : ($rawResponse['urlhaus_reference'] ?? null),
            responseSummary: [
                'query_status' => $qStatus,
                'threat' => $rawResponse['threat'] ?? null,
                'url_status' => $rawResponse['url_status'] ?? null,
                'tags' => $rawResponse['tags'] ?? [],
                'date_added' => $rawResponse['date_added'] ?? null,
            ]
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        return ['remaining' => null, 'limit' => null, 'reset_after_seconds' => null];
    }
}
