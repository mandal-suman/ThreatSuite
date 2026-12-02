<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;

final class PhishTankAdapter implements ProviderAdapterInterface
{
    public function __construct(private readonly HttpTransport $http)
    {
    }

    public function providerKey(): string
    {
        return 'phishtank';
    }

    public function supportedIndicatorTypes(): array
    {
        return ['url'];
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

        $postFields = ['url' => $normalizedIndicator, 'format' => 'json'];
        if ($apiKey !== '') {
            $postFields['app_key'] = $apiKey;
        }

        $resp = $this->http->request(
            'POST',
            'https://checkurl.phishtank.com/checkurl/',
            ['Content-Type: application/x-www-form-urlencoded'],
            http_build_query($postFields)
        );

        $quota = $this->quotaState($resp['headers']);
        if ($resp['timed_out']) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'url_check', 'timeout', termsProfile: 'commercial_use_stated', error: new ProviderError(ProviderError::TIMEOUT, 'PhishTank request timed out.', $now, true));
        }
        if ($resp['status'] === 509 || $resp['status'] === 429) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'url_check', 'rate_limited', quotaRemaining: $quota['remaining'], termsProfile: 'commercial_use_stated', error: new ProviderError(ProviderError::RATE_LIMITED, 'PhishTank hourly request limit exceeded.', $now, true, $quota['reset_after_seconds']));
        }
        if ($resp['status'] === 401 || $resp['status'] === 403) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'url_check', 'error', termsProfile: 'commercial_use_stated', error: new ProviderError(ProviderError::AUTH_FAILED, 'PhishTank API key rejected.', $now));
        }
        if ($resp['status'] < 200 || $resp['status'] >= 300 || $resp['error'] !== null) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'url_check', 'error', termsProfile: 'commercial_use_stated', error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'PhishTank unavailable (HTTP ' . $resp['status'] . ').', $now, true));
        }

        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded) || !isset($decoded['results'])) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'url_check', 'error', termsProfile: 'commercial_use_stated', error: new ProviderError(ProviderError::UNKNOWN_PROVIDER_ERROR, 'Invalid PhishTank JSON response.', $now));
        }

        $norm = $this->normalizeResponse($decoded, $indicatorType, $normalizedIndicator);
        return new NormalizedEnrichmentResult(
            organizationId: $orgId,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'url_check',
            status: $norm->status,
            providerResult: $norm->providerResult,
            providerConfidence: $norm->providerConfidence,
            providerReference: $norm->providerReference,
            responseSummary: $norm->responseSummary,
            rawResponseRef: hash('sha256', $resp['body']),
            fetchedAtUtc: $now,
            expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $ttl),
            visibility: 'submitted_url_lookup',
            quotaRemaining: $quota['remaining'],
            termsProfile: 'commercial_use_stated'
        );
    }

    public function sync(?string $cursor, array $context = []): array
    {
        return ['records' => [], 'next_cursor' => null, 'error' => null];
    }

    public function healthCheck(array $tenantConfig): bool
    {
        $res = $this->lookup('url', 'https://example.invalid/healthcheck', ['api_key' => $tenantConfig['api_key'] ?? '', 'organization_id' => 0]);
        return in_array($res->status, ['success', 'no_match'], true);
    }

    public function normalizeResponse(array $rawResponse, string $indicatorType, string $normalizedIndicator): NormalizedEnrichmentResult
    {
        $r = $rawResponse['results'] ?? [];
        $inDb = (bool) ($r['in_database'] ?? false);
        $valid = (bool) ($r['valid'] ?? false);
        $verified = (bool) ($r['verified'] ?? false);

        if (!$inDb) {
            $status = 'no_match';
            $verdict = 'No match found in PhishTank database';
            $conf = null;
        } else {
            $status = 'success';
            $verdict = $valid ? 'Listed in PhishTank (verified valid phish)' : 'Listed in PhishTank (not currently marked valid)';
            $conf = ($valid && $verified) ? 90 : 50;
        }

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'url_check',
            status: $status,
            providerResult: $verdict,
            providerConfidence: $conf,
            providerReference: isset($r['phish_id']) ? (string) $r['phish_id'] : null,
            responseSummary: [
                'in_database' => $inDb,
                'verified' => $verified,
                'valid' => $valid,
                'phish_id' => $r['phish_id'] ?? null,
                'phish_detail_page' => $r['phish_detail_page'] ?? null,
            ]
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        $limit = isset($responseHeaders['x-request-limit']) ? (int) $responseHeaders['x-request-limit'] : null;
        $count = isset($responseHeaders['x-request-count']) ? (int) $responseHeaders['x-request-count'] : null;
        return [
            'remaining' => ($limit !== null && $count !== null) ? max(0, $limit - $count) : null,
            'limit' => $limit,
            'reset_after_seconds' => isset($responseHeaders['retry-after']) ? (int) $responseHeaders['retry-after'] : null,
        ];
    }
}
