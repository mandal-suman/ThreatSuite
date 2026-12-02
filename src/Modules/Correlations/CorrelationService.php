<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Correlations;

use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\IOCVault\IocNormalizer;
use ThreatSuite\Modules\IOCVault\IocRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

class CorrelationService
{
    public const DISPOSITIONS = ['needs_review', 'relevant', 'expected_benign', 'false_positive'];

    public function __construct(
        private readonly CorrelationRepository $repo,
        private readonly IocRepository $iocRepo,
        private readonly CaseRepository $caseRepo,
        private readonly RbacService $rbac,
        private readonly AuditService $audit
    ) {
    }

    /**
     * Match normalized indicators from a workbench against organization-scoped IOCVault and prior sightings.
     *
     * @param list<array{type: string, value: string, context: string}> $indicators
     * @return int Number of newly created correlation rows
     */
    public function correlateCaseIndicators(
        AuthContext $ctx,
        int $caseId,
        ?int $artifactId,
        string $sourceModule,
        array $indicators,
        Request $request
    ): int {
        $orgId = (int) $ctx->organizationId;
        $newMatches = 0;

        foreach ($indicators as $ind) {
            try {
                $norm = IocNormalizer::normalize($ind['type'], $ind['value']);
            } catch (ValidationException) {
                continue;
            }

            if ($norm['is_private_or_reserved']) {
                // Skip private/RFC1918 correlation noise unless explicitly in IOCVault
                $ioc = $this->iocRepo->findByTypeAndNormalized($orgId, $norm['type'], $norm['normalized']);
                if ($ioc === null) {
                    continue;
                }
            } else {
                $ioc = $this->iocRepo->findByTypeAndNormalized($orgId, $norm['type'], $norm['normalized']);
            }

            if ($ioc !== null && $ioc['disposition'] !== 'false_positive') {
                $created = $this->repo->upsertCorrelation([
                    'organization_id' => $orgId,
                    'case_id' => $caseId,
                    'artifact_id' => $artifactId,
                    'source_module' => $sourceModule,
                    'indicator_type' => $norm['type'],
                    'normalized_value' => $norm['normalized'],
                    'original_value' => $ind['value'],
                    'match_source' => 'ioc_vault',
                    'matched_ioc_id' => (int) $ioc['id'],
                    'related_case_id' => null,
                    'related_artifact_id' => null,
                    'context_summary' => sprintf(
                        'Matched IOCVault (%s, %s, source: %s) from %s',
                        $ioc['threat_level'],
                        $ioc['tlp'],
                        $ioc['source_provider'],
                        $ind['context']
                    ),
                    'rule_version' => '1.0.0',
                ]);
                if ($created) {
                    $newMatches++;
                }
            }

            $priorSightings = $this->iocRepo->findHistoricalSightingsExcludingCase(
                $orgId,
                $norm['type'],
                $norm['normalized'],
                $caseId,
                5
            );
            foreach ($priorSightings as $sight) {
                $created = $this->repo->upsertCorrelation([
                    'organization_id' => $orgId,
                    'case_id' => $caseId,
                    'artifact_id' => $artifactId,
                    'source_module' => $sourceModule,
                    'indicator_type' => $norm['type'],
                    'normalized_value' => $norm['normalized'],
                    'original_value' => $ind['value'],
                    'match_source' => 'historical_sighting',
                    'matched_ioc_id' => (int) $sight['ioc_id'],
                    'related_case_id' => $sight['case_id'] !== null ? (int) $sight['case_id'] : null,
                    'related_artifact_id' => $sight['artifact_id'] !== null ? (int) $sight['artifact_id'] : null,
                    'context_summary' => sprintf(
                        'Observed in prior %s (%s) via %s',
                        $sight['case_key'] ?? 'organization sighting',
                        $sight['source_module'],
                        $ind['context']
                    ),
                    'rule_version' => '1.0.0',
                ]);
                if ($created) {
                    $newMatches++;
                }
            }
        }

        if ($newMatches > 0) {
            $this->caseRepo->recordEvent(
                $caseId,
                $orgId,
                $ctx->userId,
                'correlation.matched',
                "{$newMatches} cross-module indicator match(es) recorded from {$sourceModule}",
                ['source_module' => $sourceModule, 'new_matches' => $newMatches]
            );
            $this->audit->record(
                $orgId,
                $ctx->userId,
                'user',
                $ctx->roleSnapshot(),
                'correlation',
                'correlation.match_found',
                'success',
                $request,
                'case',
                (string) $caseId,
                $caseId,
                $artifactId,
                ['source_module' => $sourceModule, 'new_matches' => $newMatches],
                null,
                $ctx->sessionRef
            );
        }

        return $newMatches;
    }

    public function updateDisposition(AuthContext $ctx, string $correlationUid, string $disposition, string $reason, Request $request): void
    {
        $this->rbac->requirePermission($ctx, 'cases.update', $request, 'correlation', $correlationUid);
        $orgId = (int) $ctx->organizationId;

        $row = $this->repo->findByUidForOrg($correlationUid, $orgId);
        if ($row === null) {
            throw new NotFoundException('Correlation record not found.');
        }
        if (!in_array($disposition, self::DISPOSITIONS, true)) {
            throw new ValidationException('Invalid correlation disposition.');
        }

        $this->repo->updateDisposition($correlationUid, $orgId, $disposition, trim($reason), $ctx->userId);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'correlation',
            'correlation.disposition_update',
            'success',
            $request,
            'correlation',
            $correlationUid,
            (int) $row['case_id'],
            $row['artifact_id'] !== null ? (int) $row['artifact_id'] : null,
            ['before' => $row['disposition'], 'after' => $disposition, 'reason' => trim($reason)],
            null,
            $ctx->sessionRef
        );
    }
}
