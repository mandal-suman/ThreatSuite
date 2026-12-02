<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;

final class IpInfoLiteAdapter implements ProviderAdapterInterface
{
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

        if ($token === '') {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn', 'error', termsProfile: 'commercial_review_required', error: new ProviderError(ProviderError::AUTH_FAILED, 'IPinfo Lite API token is not configured.', $now));
        }

        $url = 'https://api.ipinfo.io/lite/' . rawurlencode($normalizedIndicator);
        $resp = $this->http->request('GET', $url, [
            'Authorization: Bearer ' . $token,
            'Accept: application/json',
        ]);

        if ($resp['timed_out']) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn', 'timeout', termsProfile: 'commercial_review_required', error: new ProviderError(ProviderError::TIMEOUT, 'IPinfo Lite request timed out.', $now, true));
        }
        if ($resp['status'] === 401 || $resp['status'] === 403) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn', 'error', termsProfile: 'commercial_review_required', error: new ProviderError(ProviderError::AUTH_FAILED, 'IPinfo Lite token rejected.', $now));
        }
        if ($resp['status'] === 429) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn', 'rate_limited', termsProfile: 'commercial_review_required', error: new ProviderError(ProviderError::RATE_LIMITED, 'IPinfo Lite rate limit exceeded.', $now, true));
        }
        if ($resp['status'] < 200 || $resp['status'] >= 300 || $resp['error'] !== null) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn', 'error', termsProfile: 'commercial_review_required', error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'IPinfo Lite unavailable (HTTP ' . $resp['status'] . ').', $now, true));
        }

        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded)) {
            return new NormalizedEnrichmentResult($orgId, $this->providerKey(), $indicatorType, $normalizedIndicator, 'ip_geo_asn', 'error', termsProfile: 'commercial_review_required', error: new ProviderError(ProviderError::UNKNOWN_PROVIDER_ERROR, 'Invalid IPinfo Lite JSON response.', $now));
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
        $res = $this->lookup('ipv4', '8.8.8.8', ['api_key' => $tenantConfig['api_key'], 'organization_id' => 0]);
        return $res->status === 'success';
    }

    public function normalizeResponse(array $rawResponse, string $indicatorType, string $normalizedIndicator): NormalizedEnrichmentResult
    {
        $country = $rawResponse['country'] ?? ($rawResponse['country_code'] ?? 'Unknown');
        $asName = $rawResponse['as_name'] ?? ($rawResponse['asn'] ?? 'Unknown ASN');
        $asn = $rawResponse['asn'] ?? null;

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'ip_geo_asn',
            status: 'success',
            providerResult: sprintf('Network context: %s (%s)', $asName, $country),
            responseSummary: [
                'country' => $rawResponse['country'] ?? null,
                'country_code' => $rawResponse['country_code'] ?? null,
                'continent' => $rawResponse['continent'] ?? null,
                'asn' => $asn,
                'as_name' => $rawResponse['as_name'] ?? null,
                'as_domain' => $rawResponse['as_domain'] ?? null,
            ]
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        return ['remaining' => null, 'limit' => null, 'reset_after_seconds' => null];
    }
}
