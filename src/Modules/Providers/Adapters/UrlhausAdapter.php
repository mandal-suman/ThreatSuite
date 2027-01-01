<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;

/**
 * DEPRECATED — abuse.ch URLhaus Community API is not licensed for commercial products/services.
 * Kept solely for historical record compatibility. NEVER performs outbound network calls.
 */
final class UrlhausAdapter implements ProviderAdapterInterface
{
    public const DEPRECATION_MESSAGE = 'URLhaus Community API integration is retired (not licensed for commercial products/services). No outbound lookup was performed.';

    public function __construct(private readonly ?HttpTransport $http = null)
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
        return [];
    }

    public function validateConfiguration(array $tenantConfig): bool
    {
        return false;
    }

    public function lookup(string $indicatorType, string $normalizedIndicator, array $context = []): NormalizedEnrichmentResult
    {
        $now = gmdate('Y-m-d H:i:s');
        return new NormalizedEnrichmentResult(
            organizationId: (int) ($context['organization_id'] ?? 0),
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'urlhaus_lookup',
            status: NormalizedEnrichmentResult::STATUS_DISABLED,
            providerResult: 'Historical — provider retired',
            termsProfile: 'deprecated_non_commercial',
            error: new ProviderError(ProviderError::DISABLED_PROVIDER, self::DEPRECATION_MESSAGE, $now, false),
            adapterVersion: 'retired',
            attributionText: 'Historical — provider retired (URLhaus).',
            termsUrl: 'https://www.spamhaus.com/resource-center/abuse-ch-api-whats-new-and-whats-coming/',
            isHistorical: true
        );
    }

    public function sync(?string $cursor, array $context = []): array
    {
        return ['records' => [], 'next_cursor' => null, 'error' => new ProviderError(ProviderError::DISABLED_PROVIDER, self::DEPRECATION_MESSAGE, gmdate('Y-m-d H:i:s'))];
    }

    public function healthCheck(array $tenantConfig): bool
    {
        return false;
    }

    public function normalizeResponse(array $rawResponse, string $indicatorType, string $normalizedIndicator): NormalizedEnrichmentResult
    {
        $qStatus = strtolower((string) ($rawResponse['query_status'] ?? 'no_results'));
        $isHit = $qStatus === 'ok';
        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'urlhaus_lookup',
            status: $isHit ? NormalizedEnrichmentResult::STATUS_SUCCESS : NormalizedEnrichmentResult::STATUS_NO_MATCH,
            providerResult: 'Historical — provider retired',
            providerReference: isset($rawResponse['id']) ? (string) $rawResponse['id'] : null,
            responseSummary: [
                'query_status' => $qStatus,
                'threat' => $rawResponse['threat'] ?? null,
                'historical' => true,
            ],
            adapterVersion: 'retired',
            attributionText: 'Historical — provider retired (URLhaus).',
            isHistorical: true
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        return ['remaining' => null, 'limit' => null, 'reset_after_seconds' => null];
    }
}
