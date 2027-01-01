<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Jobs;

use ThreatSuite\Contracts\JobHandlerInterface;
use ThreatSuite\Modules\Audit\AuditService;

/**
 * Dispatches tenant-scoped asynchronous jobs with optional idempotency keys and audit logging.
 */
final class JobDispatcher
{
    /** @var array<string, JobHandlerInterface> */
    private array $handlers = [];

    public function __construct(
        private readonly JobRepository $repo,
        private readonly ?AuditService $audit = null
    ) {
    }

    public function registerHandler(JobHandlerInterface $handler): void
    {
        $this->handlers[$handler->jobType()] = $handler;
    }

    public function getHandler(string $jobType): ?JobHandlerInterface
    {
        return $this->handlers[$jobType] ?? null;
    }

    /** @param array<string, mixed> $payload */
    public function dispatch(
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
        // Guard: never allow plaintext credentials in queued job payloads
        foreach (['api_key', 'password', 'secret', 'token', 'access_token', 'credential'] as $forbidden) {
            if (array_key_exists($forbidden, $payload)) {
                throw new \InvalidArgumentException("Job payload must not contain sensitive key '{$forbidden}'.");
            }
        }

        $jobUid = $this->repo->enqueue(
            $organizationId,
            $jobType,
            $payload,
            $queueName,
            $idempotencyKey,
            $priority,
            $maxAttempts,
            $requestedBy,
            $requestId,
            $delaySeconds
        );

        return $jobUid;
    }
}
