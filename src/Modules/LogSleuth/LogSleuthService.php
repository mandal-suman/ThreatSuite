<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\LogSleuth;

use ThreatSuite\Contracts\IocSightingDto;
use ThreatSuite\Contracts\RelationshipDto;
use ThreatSuite\Core\Config;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Correlations\CorrelationService;
use ThreatSuite\Modules\EnvelopeX\EnvelopeXRepository;
use ThreatSuite\Modules\Evidence\EvidenceRepository;
use ThreatSuite\Modules\Evidence\EvidenceVaultService;
use ThreatSuite\Modules\Findings\WorkbenchEmitter;
use ThreatSuite\Modules\IOCVault\IocVaultService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;
use ThreatSuite\Modules\Rules\RuleRegistry;

class LogSleuthService
{
    public function __construct(
        private readonly LogSleuthParser $parser,
        private readonly LogSleuthRepository $repo,
        private readonly EnvelopeXRepository $parserRunRepo,
        private readonly EvidenceVaultService $vault,
        private readonly EvidenceRepository $evidenceRepo,
        private readonly CaseService $caseService,
        private readonly CaseRepository $caseRepo,
        private readonly IocVaultService $iocVault,
        private readonly CorrelationService $correlations,
        private readonly RbacService $rbac,
        private readonly AuditService $audit,
        private readonly Config $config,
        private readonly ?WorkbenchEmitter $emitter = null
    ) {
    }

    /** @param array<string, mixed>|null $uploadedFile */
    public function ingestAndAnalyze(
        AuthContext $ctx,
        int $caseId,
        ?array $uploadedFile,
        string $format,
        string $assumedTimezone,
        int $authFailThreshold,
        int $authFailWindowSec,
        Request $request
    ): string {
        $case = $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'analysis.run', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;

        if ($uploadedFile === null || ($uploadedFile['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
            throw new ValidationException('Select a .log or .txt file to quarantine and parse.');
        }

        $intake = $this->vault->ingestUploadedFile($ctx, $caseId, $uploadedFile, 'logsleuth', $request);
        $artifactId = $intake['artifact_id'];
        $artifact = $this->evidenceRepo->findByUidForOrg($intake['artifact_uid'], $orgId);
        if ($artifact === null) {
            throw new NotFoundException('Quarantined log artifact not found.');
        }

        $quarantineRoot = realpath($this->config->resolvePath((string) $this->config->get('app.storage.quarantine', 'storage/quarantine')));
        $filePath = $quarantineRoot . '/' . ltrim((string) $artifact['storage_key'], '/');

        $result = $this->parser->parseFile($filePath, [
            'organization_id' => $orgId,
            'case_id' => $caseId,
            'artifact_id' => $artifactId,
            'format' => $format,
            'assumed_timezone' => $assumedTimezone,
            'auth_fail_threshold' => $authFailThreshold,
            'auth_fail_window_seconds' => $authFailWindowSec,
        ]);

        $this->parserRunRepo->recordParserRun(
            $orgId,
            $artifactId,
            $caseId,
            $this->parser->moduleKey(),
            $this->parser->parserVersion(),
            $result->status,
            $result->durationMs,
            $result->qualityMetrics,
            $result->errors !== [] ? 'UNMATCHED_LINES_PRESENT' : null
        );

        $analysisUid = AuditService::uuidV4();
        $data = $result->structuredData;

        $this->repo->saveAnalysisWithEvents([
            'analysis_uid' => $analysisUid,
            'organization_id' => $orgId,
            'case_id' => $caseId,
            'artifact_id' => $artifactId,
            'parser_format' => $data['parser_format'] ?? 'syslog',
            'parser_version' => $result->parserVersion,
            'assumed_timezone' => $data['assumed_timezone'] ?? 'UTC',
            'total_lines' => $data['total_lines'] ?? 0,
            'parsed_lines' => $data['parsed_lines'] ?? 0,
            'skipped_lines' => $data['skipped_lines'] ?? 0,
            'summary' => $data['summary'] ?? [],
            'detections' => $data['detections'] ?? [],
            'extracted_indicators' => $data['extracted_indicators'] ?? [],
            'sample_errors' => $data['sample_errors'] ?? [],
            'analyzed_by' => $ctx->userId,
            'analyzed_at' => gmdate('Y-m-d H:i:s'),
        ], $data['events'] ?? []);

        $corrInputs = [];
        foreach ($result->sightings as $s) {
            $corrInputs[] = ['type' => $s->indicatorType, 'value' => $s->originalValue, 'context' => $s->fieldContext];
        }
        $this->correlations->correlateCaseIndicators($ctx, $caseId, $artifactId, 'logsleuth', $corrInputs, $request);

        // Emit unified analysis_run, platform_findings, and platform_relationships
        if ($this->emitter !== null) {
            $run = $this->emitter->startRun($orgId, $caseId, $artifactId, 'logsleuth', $result->parserVersion, RuleRegistry::RULESET_VERSION, $ctx->userId, 'user', $request->requestId());
            $runStatus = $result->status === 'failed' ? 'failed' : (((int) ($data['skipped_lines'] ?? 0)) > 0 ? 'partial' : 'succeeded');
            foreach ((array) ($data['detections'] ?? []) as $det) {
                if (!is_array($det)) {
                    continue;
                }
                $detRule = (string) ($det['rule_id'] ?? $det['type'] ?? 'LS-RULE');
                $detTitle = (string) ($det['title'] ?? $det['rule_name'] ?? 'LogSleuth rule detection');
                $detSummary = (string) ($det['explanation'] ?? $det['summary'] ?? 'Transparent rule threshold matched.');
                $detSev = strtolower((string) ($det['severity'] ?? 'medium'));
                $sampleLine = isset($det['sample_lines'][0]) ? (string) $det['sample_lines'][0] : null;
                $this->emitter->emitSimpleFinding(
                    $orgId, $caseId, $artifactId, $run['id'],
                    'logsleuth', 'rule', $detRule, $detTitle, $detSummary,
                    in_array($detSev, ['informational', 'low', 'medium', 'high', 'critical'], true) ? $detSev : 'medium',
                    null, $detRule, RuleRegistry::RULESET_VERSION,
                    isset($det['key']) ? (string) $det['key'] : null,
                    isset($det['key']) ? (string) $det['key'] : null,
                    $sampleLine !== null ? 'line' : null,
                    $sampleLine,
                    'Automated log rule detection; verify context against NAT, health checks, and legitimate automation.',
                    $det
                );
            }
            foreach (array_slice($result->sightings, 0, 50) as $s) {
                $this->emitter->link(new RelationshipDto(
                    $orgId, $caseId,
                    'artifact', (string) $artifact['artifact_uid'],
                    $s->indicatorType, $s->normalizedValue,
                    RelationshipDto::TYPE_OBSERVED_IN,
                    'logsleuth',
                    'Observed in log artifact (' . $s->fieldContext . ')',
                    $artifactId
                ));
            }
            $this->emitter->finishRun(
                $run['id'], $runStatus,
                (int) ($data['total_lines'] ?? 0),
                (int) ($data['parsed_lines'] ?? 0),
                (int) ($data['skipped_lines'] ?? 0),
                $result->durationMs
            );
        }

        $this->caseRepo->recordEvent($caseId, $orgId, $ctx->userId, 'logsleuth.analyzed', "LogSleuth parsed {$artifact['original_filename']} ({$data['parsed_lines']}/{$data['total_lines']} lines)", [
            'analysis_uid' => $analysisUid,
            'format' => $data['parser_format'],
            'detections' => count($data['detections'] ?? []),
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'logsleuth',
            'logsleuth.parse',
            $result->status === 'failed' ? 'failure' : 'success',
            $request,
            'logsleuth_analysis',
            $analysisUid,
            $caseId,
            $artifactId,
            [
                'format' => $data['parser_format'],
                'parsed_lines' => $data['parsed_lines'],
                'skipped_lines' => $data['skipped_lines'],
                'detections' => count($data['detections'] ?? []),
            ],
            null,
            $ctx->sessionRef
        );

        return $analysisUid;
    }

    /** @param list<string> $selectedIps */
    public function promoteIpsToIocVault(AuthContext $ctx, string $analysisUid, array $selectedIps, Request $request): int
    {
        $this->rbac->requirePermission($ctx, 'iocs.create', $request, 'logsleuth_analysis', $analysisUid);
        $orgId = (int) $ctx->organizationId;
        $analysis = $this->repo->findByUidForOrg($analysisUid, $orgId);
        if ($analysis === null) {
            throw new NotFoundException('LogSleuth analysis not found.');
        }

        $caseId = (int) $analysis['case_id'];
        $artifactId = (int) $analysis['artifact_id'];
        $this->caseService->getAuthorizedCase($ctx, $caseId, $request);

        $dtos = [];
        $corrInputs = [];
        $now = gmdate('Y-m-d H:i:s');
        foreach ($selectedIps as $ip) {
            $clean = trim($ip);
            if (filter_var($clean, FILTER_VALIDATE_IP) === false) {
                continue;
            }
            $type = str_contains($clean, ':') ? 'ipv6' : 'ipv4';
            $dtos[] = new IocSightingDto($orgId, $caseId, $artifactId, 'logsleuth', $type, $clean, $clean, 'LogSleuth extracted IP', $now);
            $corrInputs[] = ['type' => $type, 'value' => $clean, 'context' => 'LogSleuth promoted IP'];
        }

        $added = $this->iocVault->recordSightings($dtos, $ctx->userId);
        $this->correlations->correlateCaseIndicators($ctx, $caseId, $artifactId, 'logsleuth', $corrInputs, $request);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'logsleuth',
            'logsleuth.promote_iocs',
            'success',
            $request,
            'logsleuth_analysis',
            $analysisUid,
            $caseId,
            $artifactId,
            ['promoted_sightings' => $added],
            null,
            $ctx->sessionRef
        );

        return $added;
    }
}
