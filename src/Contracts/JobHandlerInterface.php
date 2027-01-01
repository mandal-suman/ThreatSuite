<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

/**
 * Contract for unified background job handlers executed by JobWorker.
 * Handlers MUST revalidate tenant and object scope at execution time and be idempotent.
 */
interface JobHandlerInterface
{
    public function jobType(): string;

    /**
     * @param array<string, mixed> $job Row from platform_jobs
     * @param array<string, mixed> $payload Decoded JSON payload
     * @return array<string, mixed> Safe result summary (no secrets/raw evidence)
     */
    public function handle(array $job, array $payload): array;
}
