<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

final readonly class ProviderError
{
    public const AUTH_FAILED = 'AUTH_FAILED';
    public const QUOTA_EXCEEDED = 'QUOTA_EXCEEDED';
    public const RATE_LIMITED = 'RATE_LIMITED';
    public const TIMEOUT = 'TIMEOUT';
    public const PROVIDER_UNAVAILABLE = 'PROVIDER_UNAVAILABLE';
    public const INVALID_INDICATOR = 'INVALID_INDICATOR';
    public const INVALID_RESPONSE = 'INVALID_RESPONSE';
    public const POLICY_BLOCKED = 'POLICY_BLOCKED';
    public const SENSITIVE_DATA_BLOCKED = 'SENSITIVE_DATA_BLOCKED';
    public const DISABLED_PROVIDER = 'DISABLED_PROVIDER';
    public const UNSUPPORTED_INDICATOR = 'UNSUPPORTED_INDICATOR';
    public const PARTIAL_RESPONSE = 'PARTIAL_RESPONSE';
    public const UNKNOWN_PROVIDER_ERROR = 'UNKNOWN_PROVIDER_ERROR';

    public function __construct(
        public string $errorClass,
        public string $safeMessage,
        public string $occurredAtUtc,
        public bool $retryable = false,
        public ?int $retryAfterSeconds = null
    ) {
    }
}
