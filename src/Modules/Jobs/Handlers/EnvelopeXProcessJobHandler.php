<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Jobs\Handlers;

use ThreatSuite\Contracts\JobHandlerInterface;
use ThreatSuite\Modules\EnvelopeX\EmailIngestionService;

/**
 * Unified job handler bridging EnvelopeX asynchronous pipeline execution into platform_jobs.
 * Independently revalidates organization_id from the job row before execution.
 */
final class EnvelopeXProcessJobHandler implements JobHandlerInterface
{
    public const JOB_TYPE = 'envelopex.process';

    public function __construct(private readonly EmailIngestionService $ingestion)
    {
    }

    public function jobType(): string
    {
        return self::JOB_TYPE;
    }

    public function handle(array $job, array $payload): array
    {
        $orgId = (int) ($job['organization_id'] ?? 0);
        $submissionId = (int) ($payload['submission_id'] ?? 0);
        $isReprocess = (bool) ($payload['is_reprocess'] ?? false);
        if ($orgId <= 0 || $submissionId <= 0) {
            throw new \InvalidArgumentException('envelopex.process job requires valid organization_id and submission_id.');
        }

        $this->ingestion->executePipeline(
            $submissionId,
            $orgId,
            (string) ($job['job_uid'] ?? ''),
            null,
            null,
            true,
            $isReprocess
        );

        return ['submission_id' => $submissionId, 'reprocess' => $isReprocess];
    }
}
