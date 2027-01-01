<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Jobs;

use ThreatSuite\Core\Logger;

/**
 * Bounded worker loop executing registered JobHandlerInterface handlers with lease recovery,
 * attempt tracking, backoff, dead-lettering, and worker heartbeat reporting.
 */
final class JobWorker
{
    public function __construct(
        private readonly JobRepository $repo,
        private readonly JobDispatcher $dispatcher,
        private readonly Logger $logger
    ) {
    }

    /** @return array{recovered: int, processed: int, succeeded: int, failed: int, dead_lettered: int} */
    public function runBatch(string $workerId, string $queueName = 'default', int $limit = 10, int $leaseSeconds = 120): array
    {
        $recovered = $this->repo->recoverExpiredLeases();
        $jobs = $this->repo->claimJobs($workerId, $queueName, $limit, $leaseSeconds);
        $stats = ['recovered' => $recovered, 'processed' => 0, 'succeeded' => 0, 'failed' => 0, 'dead_lettered' => 0];

        $this->repo->recordHeartbeat($workerId, $queueName, $jobs === [] ? 'idle' : 'busy', 0);

        foreach ($jobs as $job) {
            $jobId = (int) $job['id'];
            $jobUid = (string) $job['job_uid'];
            $orgId = (int) $job['organization_id'];
            $jobType = (string) $job['job_type'];
            $attempts = (int) $job['attempts'];
            $maxAttempts = (int) $job['max_attempts'];
            $attemptId = $this->repo->recordAttemptStart($jobId, $orgId, $attempts, $workerId);

            $startMs = (int) floor(microtime(true) * 1000);
            $stats['processed']++;

            $handler = $this->dispatcher->getHandler($jobType);
            if ($handler === null) {
                $duration = max(0, (int) floor(microtime(true) * 1000) - $startMs);
                $newState = $this->repo->markFailed($jobId, $attemptId, $attempts, $maxAttempts, $duration, 'UNKNOWN_HANDLER', "No handler registered for job type '{$jobType}'.");
                $stats['failed']++;
                if ($newState === 'dead_letter') {
                    $stats['dead_lettered']++;
                }
                continue;
            }

            try {
                $payload = json_decode((string) $job['payload_json'], true, 32, JSON_THROW_ON_ERROR);
                $result = $handler->handle($job, is_array($payload) ? $payload : []);
                $duration = max(0, (int) floor(microtime(true) * 1000) - $startMs);
                $this->repo->markSucceeded($jobId, $attemptId, $duration, $result);
                $stats['succeeded']++;
                $this->repo->recordHeartbeat($workerId, $queueName, 'busy', $stats['processed'], $jobUid, true);
            } catch (\Throwable $e) {
                $duration = max(0, (int) floor(microtime(true) * 1000) - $startMs);
                $newState = $this->repo->markFailed($jobId, $attemptId, $attempts, $maxAttempts, $duration, 'HANDLER_ERROR', $e->getMessage());
                $stats['failed']++;
                if ($newState === 'dead_letter') {
                    $stats['dead_lettered']++;
                }
                $this->logger->error('Background job failed', [
                    'job_uid' => $jobUid,
                    'job_type' => $jobType,
                    'organization_id' => $orgId,
                    'attempt' => $attempts,
                    'new_status' => $newState,
                    'error' => $e->getMessage(),
                ]);
            }
        }

        $this->repo->recordHeartbeat($workerId, $queueName, 'idle', $stats['processed']);
        return $stats;
    }
}
