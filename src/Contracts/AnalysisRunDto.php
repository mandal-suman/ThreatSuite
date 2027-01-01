<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

final readonly class AnalysisRunDto
{
    public function __construct(
        public string $runUid,
        public int $organizationId,
        public ?int $caseId,
        public ?int $artifactId,
        public string $moduleKey,
        public string $parserVersion,
        public ?string $rulePackVersion,
        public string $status, // queued | running | succeeded | partial | failed | cancelled
        public int $itemsTotal = 0,
        public int $itemsParsed = 0,
        public int $itemsSkipped = 0,
        public ?int $durationMs = null,
        public ?string $safeErrorCode = null,
        public ?int $requestedBy = null,
        public string $actorType = 'user',
        public ?string $startedAtUtc = null,
        public ?string $completedAtUtc = null
    ) {
    }
}
