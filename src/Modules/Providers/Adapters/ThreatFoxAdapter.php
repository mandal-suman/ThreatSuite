<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;

final class ThreatFoxAdapter implements ProviderAdapterInterface
{
    public function __construct(private readonly HttpTransport $http)
    {
    }

    public function providerKey(): string
    {
        return 'threatfox';
    }

    public function supportedIndicatorTypes(): array
    {
        return ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha256'];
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
        $ttl = (int) ($context['cache_ttl_seconds'] ?? 3600);
        $now = gmdate('Y-m-d H:i:s');

        if ($apiKey === '') {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'threatfox_search', 'error', termsProfile: 'noncommercial_review_required', error: new ProviderError(ProviderError::AUTH_FAILED, 'ThreatFox Auth-Key is not configured.', $now));
        }

        $payload = json_encode(['query' => 'search_ioc', 'search_term' => $normalizedIndicator], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $resp = $this->http->request('POST', 'https://threatfox-api.abuse.ch/api/v1/', [
            'Auth-Key: ' . $apiKey,
            'Content-Type: application/json',
            'Accept: application/json',
        ], $payload);

        if ($resp['timed_out']) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'threatfox_search', 'timeout', termsProfile: 'noncommercial_review_required', error: new ProviderError(ProviderError::TIMEOUT, 'ThreatFox request timed out.', $now, true));
        }
        if ($resp['status'] === 401 || $resp['status'] === 403) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'threatfox_search', 'error', termsProfile: 'noncommercial_review_required', error: new ProviderError(ProviderError::AUTH_FAILED, 'ThreatFox Auth-Key rejected.', $now));
        }
        if ($resp['status'] === 429) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'threatfox_search', 'rate_limited', termsProfile: 'noncommercial_review_required', error: new ProviderError(ProviderError::RATE_LIMITED, 'ThreatFox rate limit reached.', $now, true));
        }
        if ($resp['status'] < 200 || $resp['status'] >= 300 || $resp['error'] !== null) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'threatfox_search', 'error', termsProfile: 'noncommercial_review_required', error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'ThreatFox unavailable (HTTP ' . $resp['status'] . ').', $now, true));
        }

        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded)) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'threatfox_search', 'error', termsProfile: 'noncommercial_review_required', error: new ProviderError(ProviderError::UNKNOWN_PROVIDER_ERROR, 'Invalid JSON response from ThreatFox.', $now));
        }

        $norm = $this->normalizeResponse($decoded, $indicatorType, $normalizedIndicator);
        return new NormalizedEnrichmentResult(
            organizationId: $orgId,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'search_ioc',
            status: $norm->status,
            providerResult: $norm->providerResult,
            providerConfidence: $norm->providerConfidence,
            providerReference: $norm->providerReference,
            responseSummary: $norm->responseSummary,
            rawResponseRef: hash('sha256', $resp['body']),
            fetchedAtUtc: $now,
            expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $ttl),
            visibility: 'private_api_query',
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
        $qStatus = strtolower((string) ($rawResponse['query_status'] ?? 'no_result'));
        $rows = is_array($rawResponse['data'] ?? null) ? $rawResponse['data'] : [];
        $first = $rows[0] ?? null;
        $isHit = $qStatus === 'ok' && is_array($first);

        $family = is_array($first) ? (string) ($first['malware_printable'] ?? ($first['malware'] ?? 'Unknown family')) : '';
        $conf = is_array($first) && isset($first['confidence_level']) ? (int) $first['confidence_level'] : null;

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'search_ioc',
            status: $isHit ? 'success' : 'no_match',
            providerResult: $isHit ? "ThreatFox IOC match ({$family})" : 'No match found in current ThreatFox dataset',
            providerConfidence: $isHit ? ($conf ?? 75) : null,
            providerReference: is_array($first) && isset($first['id']) ? (string) $first['id'] : null,
            responseSummary: is_array($first) ? [
                'threat_type' => $first['threat_type'] ?? null,
                'malware' => $family,
                'first_seen' => $first['first_seen'] ?? null,
                'tags' => $first['tags'] ?? [],
                'match_count' => count($rows),
            ] : ['query_status' => $qStatus]
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        return ['remaining' => null, 'limit' => null, 'reset_after_seconds' => null];
    }
}
