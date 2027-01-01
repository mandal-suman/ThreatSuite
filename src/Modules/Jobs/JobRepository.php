<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Jobs;

use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Audit\AuditService;

/**
 * Transactional job storage with atomic claim/lease semantics compatible with
 * MySQL 8.x and MariaDB 10.6+/11.x (no dependency on SKIP LOCKED).
 */
class JobRepository
{
    public const MAX_PAYLOAD_BYTES = 65536;

    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, mixed> $payload */
    public function enqueue(
        int $organizationId,
        string $jobType,
        array $payload,
        string $queueName = 'default',
        ?string $idempotencyKey = null,
        int $priority = 50,
        int $maxAttempts = 3,
        ?int $requestedBy = null,
        ?string $requestId = null,
        int $delaySeconds = 0
    ): string {
        $encoded = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if (strlen($encoded) > self::MAX_PAYLOAD_BYTES) {
            throw new \InvalidArgumentException('Job payload exceeds maximum allowed size (64 KB).');
        }

        if ($idempotencyKey !== null && $idempotencyKey !== '') {
            $existing = $this->db->fetchOne(
                'SELECT job_uid FROM platform_jobs WHERE organization_id = ? AND idempotency_key = ? LIMIT 1',
                [$organizationId, mb_substr($idempotencyKey, 0, 191)]
            );
            if ($existing !== null) {
                return (string) $existing['job_uid'];
            }
        }

        $uid = AuditService::uuidV4();
        $now = gmdate('Y-m-d H:i:s');
        $available = gmdate('Y-m-d H:i:s', time() + max(0, $delaySeconds));

        $this->db->execute(
            'INSERT INTO platform_jobs (
                job_uid, organization_id, queue_name, job_type, idempotency_key, payload_json,
                status, priority, attempts, max_attempts, available_at, requested_by, request_id,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, \'queued\', ?, 0, ?, ?, ?, ?, ?, ?)',
            [
                $uid,
                $organizationId,
                mb_substr($queueName, 0, 64),
                mb_substr($jobType, 0, 64),
                $idempotencyKey !== null && $idempotencyKey !== '' ? mb_substr($idempotencyKey, 0, 191) : null,
                $encoded,
                max(1, min(100, $priority)),
                max(1, min(10, $maxAttempts)),
                $available,
                $requestedBy,
                $requestId !== null ? substr($requestId, 0, 32) : null,
                $now,
                $now,
            ]
        );
        return $uid;
    }

    /**
     * Atomically recover expired leases back to retry_wait/queued or dead_letter.
     */
    public function recoverExpiredLeases(): int
    {
        $now = gmdate('Y-m-d H:i:s');
        $expired = $this->db->fetchAll(
            "SELECT id, attempts, max_attempts FROM platform_jobs
             WHERE status IN ('leased', 'running') AND lease_expires_at IS NOT NULL AND lease_expires_at < ?
             LIMIT 100",
            [$now]
        );
        $recovered = 0;
        foreach ($expired as $row) {
            $id = (int) $row['id'];
            $attempts = (int) $row['attempts'];
            $max = (int) $row['max_attempts'];
            $newStatus = $attempts >= $max ? 'dead_letter' : 'retry_wait';
            $affected = $this->db->execute(
                "UPDATE platform_jobs
                 SET status = ?, worker_id = NULL, lease_expires_at = NULL,
                     last_error_code = 'LEASE_EXPIRED', last_error_message = 'Worker lease expired before completion.',
                     available_at = ?, updated_at = ?
                 WHERE id = ? AND status IN ('leased', 'running') AND lease_expires_at < ?",
                [$newStatus, $now, $now, $id, $now]
            );
            $recovered += $affected;
        }
        return $recovered;
    }

    /**
     * Claim up to $limit jobs atomically using optimistic conditional UPDATE.
     * Two concurrent workers cannot claim the same job.
     *
     * @return list<array<string, mixed>>
     */
    public function claimJobs(string $workerId, string $queueName = 'default', int $limit = 10, int $leaseSeconds = 120): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $leaseUntil = gmdate('Y-m-d H:i:s', time() + max(15, min(900, $leaseSeconds)));
        $candidates = $this->db->fetchAll(
            "SELECT id FROM platform_jobs
             WHERE queue_name = ? AND status IN ('queued', 'retry_wait') AND available_at <= ?
             ORDER BY priority ASC, available_at ASC, id ASC
             LIMIT ?",
            [$queueName, $now, max(1, min(100, $limit * 2))]
        );

        $claimed = [];
        foreach ($candidates as $cand) {
            if (count($claimed) >= $limit) {
                break;
            }
            $id = (int) $cand['id'];
            $updated = $this->db->execute(
                "UPDATE platform_jobs
                 SET status = 'running', worker_id = ?, lease_expires_at = ?,
                     attempts = attempts + 1, started_at = COALESCE(started_at, ?), updated_at = ?
                 WHERE id = ? AND status IN ('queued', 'retry_wait')",
                [$workerId, $leaseUntil, $now, $now, $id]
            );
            if ($updated === 1) {
                $job = $this->db->fetchOne('SELECT * FROM platform_jobs WHERE id = ? LIMIT 1', [$id]);
                if ($job !== null) {
                    $claimed[] = $job;
                }
            }
        }
        return $claimed;
    }

    public function recordAttemptStart(int $jobId, int $orgId, int $attemptNumber, string $workerId): int
    {
        $this->db->execute(
            "INSERT INTO platform_job_attempts (job_id, organization_id, attempt_number, worker_id, status, started_at)
             VALUES (?, ?, ?, ?, 'running', ?)",
            [$jobId, $orgId, $attemptNumber, $workerId, gmdate('Y-m-d H:i:s')]
        );
        return (int) $this->db->lastInsertId();
    }

    /** @param array<string, mixed> $summary */
    public function markSucceeded(int $jobId, int $attemptId, int $durationMs, array $summary = []): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            "UPDATE platform_jobs
             SET status = 'succeeded', lease_expires_at = NULL, completed_at = ?,
                 result_summary_json = ?, last_error_code = NULL, last_error_message = NULL, updated_at = ?
             WHERE id = ?",
            [$now, json_encode($summary, JSON_UNESCAPED_SLASHES), $now, $jobId]
        );
        $this->db->execute(
            "UPDATE platform_job_attempts SET status = 'succeeded', duration_ms = ?, finished_at = ? WHERE id = ?",
            [max(0, $durationMs), $now, $attemptId]
        );
    }

    public function markFailed(int $jobId, int $attemptId, int $attempts, int $maxAttempts, int $durationMs, string $errorCode, string $safeMessage): string
    {
        $now = gmdate('Y-m-d H:i:s');
        $isDead = $attempts >= $maxAttempts;
        $newStatus = $isDead ? 'dead_letter' : 'retry_wait';
        // Bounded exponential backoff with jitter: 10s, 40s, 160s... capped at 30 min
        $backoffSec = min(1800, (int) (10 * (4 ** max(0, $attempts - 1))) + random_int(1, 10));
        $availableAt = gmdate('Y-m-d H:i:s', time() + $backoffSec);

        $this->db->execute(
            'UPDATE platform_jobs
             SET status = ?, worker_id = NULL, lease_expires_at = NULL, available_at = ?,
                 last_error_code = ?, last_error_message = ?, updated_at = ?
             WHERE id = ?',
            [$newStatus, $availableAt, mb_substr($errorCode, 0, 64), mb_substr($safeMessage, 0, 500), $now, $jobId]
        );
        $this->db->execute(
            "UPDATE platform_job_attempts SET status = 'failed', duration_ms = ?, error_code = ?, error_message = ?, finished_at = ? WHERE id = ?",
            [max(0, $durationMs), mb_substr($errorCode, 0, 64), mb_substr($safeMessage, 0, 500), $now, $attemptId]
        );
        return $newStatus;
    }

    public function retryDeadLetter(int $organizationId, string $jobUid): bool
    {
        $now = gmdate('Y-m-d H:i:s');
        return $this->db->execute(
            "UPDATE platform_jobs SET status = 'queued', attempts = 0, available_at = ?, worker_id = NULL, lease_expires_at = NULL, updated_at = ?
             WHERE organization_id = ? AND job_uid = ? AND status = 'dead_letter'",
            [$now, $now, $organizationId, $jobUid]
        ) === 1;
    }

    public function recordHeartbeat(string $workerId, string $queueName, string $status, int $jobsProcessed, ?string $lastJobUid = null, bool $hadSuccess = false): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'INSERT INTO platform_worker_heartbeats (worker_id, queue_name, status, jobs_processed, last_job_uid, last_success_at, last_heartbeat_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE
               status = VALUES(status),
               jobs_processed = VALUES(jobs_processed),
               last_job_uid = COALESCE(VALUES(last_job_uid), last_job_uid),
               last_success_at = IF(VALUES(last_success_at) IS NOT NULL, VALUES(last_success_at), last_success_at),
               last_heartbeat_at = VALUES(last_heartbeat_at)',
            [$workerId, $queueName, $status, $jobsProcessed, $lastJobUid, $hadSuccess ? $now : null, $now]
        );
    }

    /** @return array<string, mixed> */
    public function getQueueStats(?int $organizationId = null): array
    {
        $where = $organizationId !== null ? 'WHERE organization_id = ?' : '';
        $params = $organizationId !== null ? [$organizationId] : [];
        $rows = $this->db->fetchAll("SELECT status, COUNT(*) AS cnt FROM platform_jobs {$where} GROUP BY status", $params);
        $counts = ['queued' => 0, 'leased' => 0, 'running' => 0, 'retry_wait' => 0, 'succeeded' => 0, 'dead_letter' => 0, 'cancelled' => 0];
        foreach ($rows as $r) {
            $counts[(string) $r['status']] = (int) $r['cnt'];
        }
        $oldest = $this->db->fetchOne(
            "SELECT MIN(created_at) AS oldest_queued_at FROM platform_jobs " . ($organizationId !== null ? "WHERE organization_id = ? AND status IN ('queued', 'retry_wait')" : "WHERE status IN ('queued', 'retry_wait')"),
            $params
        );
        return [
            'counts' => $counts,
            'oldest_queued_at' => $oldest['oldest_queued_at'] ?? null,
        ];
    }

    /** @return list<array<string, mixed>> */
    public function listWorkers(): array
    {
        return $this->db->fetchAll('SELECT * FROM platform_worker_heartbeats ORDER BY last_heartbeat_at DESC LIMIT 20');
    }
}
