<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

final readonly class NormalizedEnrichmentResult
{
    /** @param array<string, mixed> $responseSummary */
    public function __construct(
        public int $organizationId,
        public string $providerKey,
        public string $indicatorType,
        public string $indicatorNormalized,
        public string $queryType,
        public string $status, // 'success'|'no_match'|'partial'|'rate_limited'|'timeout'|'error'
        public ?string $providerResult = null,
        public ?int $providerConfidence = null,
        public ?string $providerReference = null,
        public array $responseSummary = [],
        public ?string $rawResponseRef = null,
        public ?string $fetchedAtUtc = null,
        public ?string $expiresAtUtc = null,
        public string $visibility = 'not_applicable',
        public ?int $quotaRemaining = null,
        public string $termsProfile = 'review_required',
        public ?ProviderError $error = null
    ) {
    }
}
