<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

final readonly class NormalizedEnrichmentResult
{
    public const STATUS_MATCH = 'match';
    public const STATUS_NOT_FOUND = 'not_found';
    public const STATUS_SUCCESS = 'success';
    public const STATUS_NO_MATCH = 'no_match';
    public const STATUS_UNSUPPORTED = 'unsupported';
    public const STATUS_BLOCKED_SENSITIVE = 'blocked_sensitive';
    public const STATUS_DISABLED = 'disabled';
    public const STATUS_PARTIAL = 'partial';
    public const STATUS_RATE_LIMITED = 'rate_limited';
    public const STATUS_TIMEOUT = 'timeout';
    public const STATUS_UNAVAILABLE = 'unavailable';
    public const STATUS_AUTH_ERROR = 'auth_error';
    public const STATUS_INVALID_RESPONSE = 'invalid_response';
    public const STATUS_ERROR = 'error';

    /** @param array<string, mixed> $responseSummary */
    public function __construct(
        public int $organizationId,
        public string $providerKey,
        public string $indicatorType,
        public string $indicatorNormalized,
        public string $queryType,
        public string $status,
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
        public ?ProviderError $error = null,
        public string $adapterVersion = '2.0.0',
        public ?string $attributionText = null,
        public ?string $termsUrl = null,
        public bool $isHistorical = false,
        public bool $confirmationRequired = true,
        public ?int $confirmedBy = null,
        public ?string $cacheKey = null,
        public ?int $observedLimit = null,
        public ?int $observedResetAfterSeconds = null
    ) {
    }

    public function isPositiveMatch(): bool
    {
        return in_array($this->status, [self::STATUS_MATCH, self::STATUS_SUCCESS], true);
    }

    public function isNegativeNoMatch(): bool
    {
        return in_array($this->status, [self::STATUS_NOT_FOUND, self::STATUS_NO_MATCH], true);
    }

    public function isCacheable(): bool
    {
        return $this->isPositiveMatch() || $this->isNegativeNoMatch();
    }

    public static function buildCacheKey(string $providerKey, string $adapterVersion, string $indicatorType, string $normalizedIndicator): string
    {
        return hash('sha256', $providerKey . '|' . $adapterVersion . '|' . $indicatorType . '|' . $normalizedIndicator);
    }
}
