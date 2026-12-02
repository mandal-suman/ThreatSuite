<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;

final class AbuseIpDbAdapter implements ProviderAdapterInterface
{
    public function __construct(private readonly HttpTransport $http)
    {
    }

    public function providerKey(): string
    {
        return 'abuseipdb';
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
        $apiKey = (string) ($context['api_key'] ?? '');
        $ttl = (int) ($context['cache_ttl_seconds'] ?? 3600);
        $now = gmdate('Y-m-d H:i:s');

        if ($apiKey === '') {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_check', 'error', termsProfile: 'commercial_review_required', error: new ProviderError(ProviderError::AUTH_FAILED, 'AbuseIPDB API key is not configured.', $now));
        }

        $url = 'https://api.abuseipdb.com/api/v2/check?' . http_build_query([
            'ipAddress' => $normalizedIndicator,
            'maxAgeInDays' => 90,
        ]);

        $resp = $this->http->request('GET', $url, [
            'Key: ' . $apiKey,
            'Accept: application/json',
        ]);

        $quota = $this->quotaState($resp['headers']);
        if ($resp['timed_out']) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_check', 'timeout', termsProfile: 'commercial_review_required', error: new ProviderError(ProviderError::TIMEOUT, 'AbuseIPDB request timed out.', $now, true));
        }
        if ($resp['status'] === 401 || $resp['status'] === 403) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_check', 'error', termsProfile: 'commercial_review_required', error: new ProviderError(ProviderError::AUTH_FAILED, 'AbuseIPDB authentication rejected.', $now));
        }
        if ($resp['status'] === 429) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_check', 'rate_limited', quotaRemaining: $quota['remaining'], termsProfile: 'commercial_review_required', error: new ProviderError(ProviderError::RATE_LIMITED, 'AbuseIPDB rate limit exceeded.', $now, true, $quota['reset_after_seconds']));
        }
        if ($resp['status'] < 200 || $resp['status'] >= 300 || $resp['error'] !== null) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_check', 'error', termsProfile: 'commercial_review_required', error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'AbuseIPDB unavailable (HTTP ' . $resp['status'] . ').', $now, true));
        }

        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded) || !isset($decoded['data']) || !is_array($decoded['data'])) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_check', 'error', termsProfile: 'commercial_review_required', error: new ProviderError(ProviderError::UNKNOWN_PROVIDER_ERROR, 'Unexpected AbuseIPDB response structure.', $now));
        }

        $result = $this->normalizeResponse($decoded, $indicatorType, $normalizedIndicator);
        return new NormalizedEnrichmentResult(
            organizationId: $orgId,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'ip_check',
            status: $result->status,
            providerResult: $result->providerResult,
            providerConfidence: $result->providerConfidence,
            providerReference: $result->providerReference,
            responseSummary: $result->responseSummary,
            rawResponseRef: hash('sha256', $resp['body']),
            fetchedAtUtc: $now,
            expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $ttl),
            visibility: 'private_api_query',
            quotaRemaining: $quota['remaining'],
            termsProfile: 'commercial_review_required'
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
        // Minimal safe check against a reserved documentation IP (does not disclose case evidence)
        $res = $this->lookup('ipv4', '192.0.2.1', ['api_key' => $tenantConfig['api_key'], 'organization_id' => 0]);
        return in_array($res->status, ['success', 'no_match'], true);
    }

    public function normalizeResponse(array $rawResponse, string $indicatorType, string $normalizedIndicator): NormalizedEnrichmentResult
    {
        $d = $rawResponse['data'] ?? [];
        $score = (int) ($d['abuseConfidenceScore'] ?? 0);
        $totalReports = (int) ($d['totalReports'] ?? 0);
        $status = $totalReports > 0 ? 'success' : 'no_match';
        $verdict = $totalReports > 0
            ? sprintf('Abuse confidence %d%% (%d report(s))', $score, $totalReports)
            : 'No match found in AbuseIPDB (0 reports)';

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'ip_check',
            status: $status,
            providerResult: $verdict,
            providerConfidence: $score,
            providerReference: $normalizedIndicator,
            responseSummary: [
                'abuse_confidence_score' => $score,
                'total_reports' => $totalReports,
                'country_code' => $d['countryCode'] ?? null,
                'isp' => $d['isp'] ?? null,
                'usage_type' => $d['usageType'] ?? null,
                'is_tor' => (bool) ($d['isTor'] ?? false),
                'last_reported_at' => $d['lastReportedAt'] ?? null,
            ]
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        return [
            'remaining' => isset($responseHeaders['x-ratelimit-remaining']) ? (int) $responseHeaders['x-ratelimit-remaining'] : null,
            'limit' => isset($responseHeaders['x-ratelimit-limit']) ? (int) $responseHeaders['x-ratelimit-limit'] : null,
            'reset_after_seconds' => isset($responseHeaders['retry-after']) ? (int) $responseHeaders['retry-after'] : null,
        ];
    }
}
