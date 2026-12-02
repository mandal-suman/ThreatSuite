<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;

final class DohAdapter implements ProviderAdapterInterface
{
    public function __construct(
        private readonly string $key, // 'google_doh' | 'cloudflare_doh'
        private readonly HttpTransport $http
    ) {
    }

    public function providerKey(): string
    {
        return $this->key;
    }

    public function supportedIndicatorTypes(): array
    {
        return ['domain'];
    }

    public function capabilities(): array
    {
        return ['dns_resolve'];
    }

    public function validateConfiguration(array $tenantConfig): bool
    {
        return true;
    }

    public function lookup(string $indicatorType, string $normalizedIndicator, array $context = []): NormalizedEnrichmentResult
    {
        $orgId = (int) ($context['organization_id'] ?? 0);
        $now = gmdate('Y-m-d H:i:s');
        $base = $this->key === 'google_doh'
            ? 'https://dns.google/resolve'
            : 'https://cloudflare-dns.com/dns-query';

        $url = $base . '?' . http_build_query(['name' => $normalizedIndicator, 'type' => 'A']);
        if ($this->key === 'google_doh') {
            $url .= '&edns_client_subnet=' . rawurlencode('0.0.0.0/0');
        }

        $resp = $this->http->request('GET', $url, ['Accept: application/dns-json']);
        if ($resp['timed_out']) {
            return new NormalizedEnrichmentResult($orgId, $this->key, $indicatorType, $normalizedIndicator, 'dns_resolve', 'timeout', termsProfile: 'public_protocol', error: new ProviderError(ProviderError::TIMEOUT, 'DoH resolver timed out.', $now, true));
        }
        if ($resp['status'] < 200 || $resp['status'] >= 300 || $resp['error'] !== null) {
            return new NormalizedEnrichmentResult($orgId, $this->key, $indicatorType, $normalizedIndicator, 'dns_resolve', 'error', termsProfile: 'public_protocol', error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'DoH resolver unavailable.', $now, true));
        }

        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded)) {
            return new NormalizedEnrichmentResult($orgId, $this->key, $indicatorType, $normalizedIndicator, 'dns_resolve', 'error', termsProfile: 'public_protocol', error: new ProviderError(ProviderError::UNKNOWN_PROVIDER_ERROR, 'Invalid DoH JSON response.', $now));
        }

        $norm = $this->normalizeResponse($decoded, $indicatorType, $normalizedIndicator);
        return new NormalizedEnrichmentResult(
            organizationId: $orgId,
            providerKey: $this->key,
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'dns_resolve',
            status: $norm->status,
            providerResult: $norm->providerResult,
            responseSummary: $norm->responseSummary,
            rawResponseRef: hash('sha256', $resp['body']),
            fetchedAtUtc: $now,
            expiresAtUtc: gmdate('Y-m-d H:i:s', time() + 300),
            visibility: 'public_resolver_query',
            termsProfile: 'public_protocol'
        );
    }

    public function sync(?string $cursor, array $context = []): array
    {
        return ['records' => [], 'next_cursor' => null, 'error' => null];
    }

    public function healthCheck(array $tenantConfig): bool
    {
        $res = $this->lookup('domain', 'example.com', ['organization_id' => 0]);
        return in_array($res->status, ['success', 'no_match'], true);
    }

    public function normalizeResponse(array $rawResponse, string $indicatorType, string $normalizedIndicator): NormalizedEnrichmentResult
    {
        $answers = (array) ($rawResponse['Answer'] ?? []);
        $status = $answers !== [] ? 'success' : 'no_match';
        $ips = array_map(static fn (array $a): string => (string) ($a['data'] ?? ''), array_filter($answers, 'is_array'));

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->key,
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'dns_resolve',
            status: $status,
            providerResult: $ips !== [] ? ('Resolved: ' . implode(', ', $ips)) : 'No DNS A answer returned',
            responseSummary: ['rcode' => $rawResponse['Status'] ?? null, 'ad' => $rawResponse['AD'] ?? null, 'answers' => $ips]
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        return ['remaining' => null, 'limit' => null, 'reset_after_seconds' => null];
    }
}
