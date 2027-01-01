<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;

/**
 * DEPRECATED — AbuseIPDB Free / Individual plans prohibit commercial use.
 * Kept solely for historical record compatibility. NEVER performs outbound network calls.
 */
final class AbuseIpDbAdapter implements ProviderAdapterInterface
{
    public const DEPRECATION_MESSAGE = 'AbuseIPDB Free/Individual integration is retired (non-commercial terms only). No outbound lookup was performed.';

    public function __construct(private readonly ?HttpTransport $http = null)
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
            queryType: 'ip_check',
            status: NormalizedEnrichmentResult::STATUS_DISABLED,
            providerResult: 'Historical — provider retired',
            termsProfile: 'deprecated_non_commercial',
            error: new ProviderError(ProviderError::DISABLED_PROVIDER, self::DEPRECATION_MESSAGE, $now, false),
            adapterVersion: 'retired',
            attributionText: 'Historical — provider retired (AbuseIPDB).',
            termsUrl: 'https://www.abuseipdb.com/legal',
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
        $d = is_array($rawResponse['data'] ?? null) ? $rawResponse['data'] : [];
        $score = (int) ($d['abuseConfidenceScore'] ?? 0);
        $totalReports = (int) ($d['totalReports'] ?? 0);

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'ip_check',
            status: $totalReports > 0 ? NormalizedEnrichmentResult::STATUS_SUCCESS : NormalizedEnrichmentResult::STATUS_NO_MATCH,
            providerResult: 'Historical — provider retired: ' . ($totalReports > 0 ? sprintf('Abuse confidence %d%% (%d report(s))', $score, $totalReports) : '0 reports'),
            providerConfidence: $score,
            providerReference: $normalizedIndicator,
            responseSummary: [
                'abuse_confidence_score' => $score,
                'total_reports' => $totalReports,
                'country_code' => $d['countryCode'] ?? null,
                'historical' => true,
            ],
            adapterVersion: 'retired',
            attributionText: 'Historical — provider retired (AbuseIPDB).',
            isHistorical: true
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        return ['remaining' => null, 'limit' => null, 'reset_after_seconds' => null];
    }
}
