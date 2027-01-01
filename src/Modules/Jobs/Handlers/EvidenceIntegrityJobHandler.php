<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Jobs\Handlers;

use ThreatSuite\Contracts\JobHandlerInterface;
use ThreatSuite\Modules\Evidence\EvidenceIntegrityService;

/**
 * Unified job handler performing bounded SHA-256 verification across quarantined artifacts.
 */
final class EvidenceIntegrityJobHandler implements JobHandlerInterface
{
    public const JOB_TYPE = 'evidence.verify_batch';

    public function __construct(private readonly EvidenceIntegrityService $integrity)
    {
    }

    public function jobType(): string
    {
        return self::JOB_TYPE;
    }

    public function handle(array $job, array $payload): array
    {
        $limit = max(1, min(200, (int) ($payload['limit'] ?? 50)));
        $workerId = (string) ($job['worker_id'] ?? 'platform-worker');
        return $this->integrity->verifyBatch($limit, $workerId);
    }
}
