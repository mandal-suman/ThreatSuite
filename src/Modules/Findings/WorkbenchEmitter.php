<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Findings;

use ThreatSuite\Contracts\EvidenceReference;
use ThreatSuite\Contracts\FindingDto;
use ThreatSuite\Contracts\RelationshipDto;
use ThreatSuite\Modules\Relationships\RelationshipService;

/**
 * Shared helper enabling all workbenches to record versioned analysis_runs,
 * normalized platform_findings, and evidence-backed platform_relationships
 * without duplicating boilerplate or mutating original evidence.
 */
final class WorkbenchEmitter
{
    public function __construct(
        private readonly AnalysisRunService $runs,
        private readonly FindingService $findings,
        private readonly RelationshipService $relationships
    ) {
    }

    /** @return array{id: int, run_uid: string} */
    public function startRun(
        int $organizationId,
        ?int $caseId,
        ?int $artifactId,
        string $moduleKey,
        string $parserVersion,
        ?string $rulePackVersion = null,
        ?int $requestedBy = null,
        string $actorType = 'user',
        ?string $requestId = null
    ): array {
        return $this->runs->startRun(
            $organizationId, $caseId, $artifactId, $moduleKey,
            $parserVersion, $rulePackVersion, $requestedBy, $actorType, $requestId
        );
    }

    public function finishRun(
        int $runId,
        string $status,
        int $itemsTotal = 0,
        int $itemsParsed = 0,
        int $itemsSkipped = 0,
        ?int $durationMs = null,
        ?string $safeErrorCode = null
    ): void {
        $this->runs->completeRun($runId, $status, $itemsTotal, $itemsParsed, $itemsSkipped, $durationMs, $safeErrorCode);
    }

    public function emitFinding(FindingDto $dto): string
    {
        return $this->findings->record($dto);
    }

    public function link(RelationshipDto $edge): string
    {
        return $this->relationships->link($edge);
    }

    /** Convenience helper for emitting a line/field/header referenced finding. */
    public function emitSimpleFinding(
        int $organizationId,
        ?int $caseId,
        ?int $artifactId,
        ?int $runId,
        string $sourceModule,
        string $sourceKind,
        string $findingType,
        string $title,
        string $summary,
        string $severity,
        ?int $confidence = null,
        ?string $ruleId = null,
        ?string $ruleVersion = null,
        ?string $observedValue = null,
        ?string $normalizedValue = null,
        ?string $locatorType = null,
        ?string $locatorValue = null,
        ?string $limitations = null,
        array $details = []
    ): string {
        $evRef = ($artifactId !== null && $locatorType !== null && $locatorValue !== null)
            ? new EvidenceReference($artifactId, $locatorType, $locatorValue)
            : null;

        return $this->findings->record(new FindingDto(
            organizationId: $organizationId,
            caseId: $caseId,
            artifactId: $artifactId,
            analysisRunId: $runId,
            sourceModule: $sourceModule,
            sourceKind: $sourceKind,
            findingType: $findingType,
            title: $title,
            summary: $summary,
            severity: $severity,
            confidence: $confidence,
            ruleId: $ruleId,
            ruleVersion: $ruleVersion,
            evidenceReference: $evRef,
            observedValue: $observedValue,
            normalizedValue: $normalizedValue,
            limitations: $limitations,
            details: $details
        ));
    }
}
