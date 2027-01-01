<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

/**
 * Standard operational state model across all ThreatSuite workbenches and shared services.
 */
final class OperationalState
{
    public const EMPTY = 'empty';
    public const QUEUED = 'queued';
    public const RUNNING = 'running';
    public const SUCCEEDED = 'succeeded';
    public const PARTIAL = 'partial';
    public const NO_MATCH = 'no_match';
    public const STALE = 'stale';
    public const RATE_LIMITED = 'rate_limited';
    public const UNAVAILABLE = 'unavailable';
    public const FAILED = 'failed';
    public const DENIED = 'denied';
    public const CANCELLED = 'cancelled';

    /** @return list<string> */
    public static function all(): array
    {
        return [
            self::EMPTY, self::QUEUED, self::RUNNING, self::SUCCEEDED, self::PARTIAL,
            self::NO_MATCH, self::STALE, self::RATE_LIMITED, self::UNAVAILABLE,
            self::FAILED, self::DENIED, self::CANCELLED,
        ];
    }

    public static function label(string $state): string
    {
        return match ($state) {
            self::EMPTY => 'No data yet',
            self::QUEUED => 'Queued',
            self::RUNNING => 'Running',
            self::SUCCEEDED => 'Succeeded',
            self::PARTIAL => 'Partial success',
            self::NO_MATCH => 'No match found',
            self::STALE => 'Stale',
            self::RATE_LIMITED => 'Rate limited',
            self::UNAVAILABLE => 'Unavailable',
            self::FAILED => 'Failed',
            self::DENIED => 'Denied by policy',
            self::CANCELLED => 'Cancelled',
            default => ucfirst(str_replace('_', ' ', $state)),
        };
    }

    public static function badgeClass(string $state): string
    {
        return match ($state) {
            self::SUCCEEDED => 'ts-result-success',
            self::PARTIAL, self::STALE, self::RATE_LIMITED => 'ts-status-pending',
            self::QUEUED, self::RUNNING => 'ts-status-investigating',
            self::FAILED, self::DENIED, self::UNAVAILABLE => 'ts-severity-high',
            default => 'ts-status-open',
        };
    }

    public static function fromProviderStatus(string $status): string
    {
        return match ($status) {
            'match', 'success' => self::SUCCEEDED,
            'not_found', 'no_match' => self::NO_MATCH,
            'partial' => self::PARTIAL,
            'rate_limited' => self::RATE_LIMITED,
            'timeout', 'unavailable' => self::UNAVAILABLE,
            'blocked_sensitive', 'disabled', 'unsupported' => self::DENIED,
            default => self::FAILED,
        };
    }
}
