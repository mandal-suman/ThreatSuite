<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;

/**
 * DEPRECATED — abuse.ch ThreatFox Community API is not licensed for commercial products/services.
 * Kept solely for historical record compatibility. NEVER performs outbound network calls.
 */
final class ThreatFoxAdapter implements ProviderAdapterInterface
{
    public const DEPRECATION_MESSAGE = 'ThreatFox Community API integration is retired (not licensed for commercial products/services). No outbound lookup was performed.';

    public function __construct(private readonly ?HttpTransport $http = null)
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
            queryType: 'search_ioc',
            status: NormalizedEnrichmentResult::STATUS_DISABLED,
            providerResult: 'Historical — provider retired',
            termsProfile: 'deprecated_non_commercial',
            error: new ProviderError(ProviderError::DISABLED_PROVIDER, self::DEPRECATION_MESSAGE, $now, false),
            adapterVersion: 'retired',
            attributionText: 'Historical — provider retired (ThreatFox).',
            termsUrl: 'https://threatfox.abuse.ch/faq/',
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
        $qStatus = strtolower((string) ($rawResponse['query_status'] ?? 'no_result'));
        $rows = is_array($rawResponse['data'] ?? null) ? $rawResponse['data'] : [];
        $first = $rows[0] ?? null;
        $isHit = $qStatus === 'ok' && is_array($first);
        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'search_ioc',
            status: $isHit ? NormalizedEnrichmentResult::STATUS_SUCCESS : NormalizedEnrichmentResult::STATUS_NO_MATCH,
            providerResult: 'Historical — provider retired',
            providerReference: is_array($first) && isset($first['id']) ? (string) $first['id'] : null,
            responseSummary: [
                'query_status' => $qStatus,
                'malware' => is_array($first) ? ($first['malware_printable'] ?? $first['malware'] ?? null) : null,
                'historical' => true,
            ],
            adapterVersion: 'retired',
            attributionText: 'Historical — provider retired (ThreatFox).',
            isHistorical: true
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        return ['remaining' => null, 'limit' => null, 'reset_after_seconds' => null];
    }
}
