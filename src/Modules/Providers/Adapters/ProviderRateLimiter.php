<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Core\Database;

/**
 * Rolling-window rate limiter for external providers (e.g. NVD 5 req / 30s, RDAP 1 req / 1s / host).
 * Supports both in-process deterministic windows (unit tests) and optional DB-backed cross-process buckets.
 */
final class ProviderRateLimiter
{
    /** @var array<string, list<int>> bucket => list of epoch milliseconds */
    private array $memoryBuckets = [];

    /** @var callable(): int */
    private $clockMs;

    public function __construct(
        private readonly ?Database $db = null,
        ?callable $clockMs = null
    ) {
        $this->clockMs = $clockMs ?? static fn (): int => (int) floor(microtime(true) * 1000);
    }

    /**
     * Attempt to acquire one request slot inside a rolling window.
     *
     * @return array{allowed: bool, retry_after_seconds: int, used: int, limit: int}
     */
    public function acquire(string $bucketKey, int $maxRequests, int $windowMs): array
    {
        $maxRequests = max(1, $maxRequests);
        $windowMs = max(100, $windowMs);
        $nowMs = ($this->clockMs)();

        if ($this->db !== null) {
            return $this->acquireDb($bucketKey, $maxRequests, $windowMs, $nowMs);
        }

        $cutoff = $nowMs - $windowMs;
        $events = array_values(array_filter(
            $this->memoryBuckets[$bucketKey] ?? [],
            static fn (int $ts): bool => $ts > $cutoff
        ));

        if (count($events) >= $maxRequests) {
            $oldest = $events[0];
            $waitMs = max(1, ($oldest + $windowMs) - $nowMs);
            $this->memoryBuckets[$bucketKey] = $events;
            return [
                'allowed' => false,
                'retry_after_seconds' => (int) ceil($waitMs / 1000),
                'used' => count($events),
                'limit' => $maxRequests,
            ];
        }

        $events[] = $nowMs;
        $this->memoryBuckets[$bucketKey] = $events;

        return [
            'allowed' => true,
            'retry_after_seconds' => 0,
            'used' => count($events),
            'limit' => $maxRequests,
        ];
    }

    /** @return array{allowed: bool, retry_after_seconds: int, used: int, limit: int} */
    private function acquireDb(string $bucketKey, int $maxRequests, int $windowMs, int $nowMs): array
    {
        $safeKey = mb_substr($bucketKey, 0, 191);
        $nowUtc = gmdate('Y-m-d H:i:s');

        return $this->db->transaction(function () use ($safeKey, $maxRequests, $windowMs, $nowMs, $nowUtc): array {
            $this->db->execute(
                'INSERT IGNORE INTO provider_rate_buckets (bucket_key, window_start_ms, window_count, updated_at)
                 VALUES (?, ?, 0, ?)',
                [$safeKey, $nowMs, $nowUtc]
            );
            $row = $this->db->fetchOne(
                'SELECT window_start_ms, window_count FROM provider_rate_buckets WHERE bucket_key = ? FOR UPDATE',
                [$safeKey]
            );
            $startMs = (int) ($row['window_start_ms'] ?? $nowMs);
            $count = (int) ($row['window_count'] ?? 0);

            if (($nowMs - $startMs) >= $windowMs) {
                $startMs = $nowMs;
                $count = 0;
            }

            if ($count >= $maxRequests) {
                $waitMs = max(1, ($startMs + $windowMs) - $nowMs);
                return [
                    'allowed' => false,
                    'retry_after_seconds' => (int) ceil($waitMs / 1000),
                    'used' => $count,
                    'limit' => $maxRequests,
                ];
            }

            $newCount = $count + 1;
            $this->db->execute(
                'UPDATE provider_rate_buckets SET window_start_ms = ?, window_count = ?, updated_at = ? WHERE bucket_key = ?',
                [$startMs, $newCount, $nowUtc, $safeKey]
            );

            return [
                'allowed' => true,
                'retry_after_seconds' => 0,
                'used' => $newCount,
                'limit' => $maxRequests,
            ];
        });
    }
}
