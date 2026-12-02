<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Core\Config;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Correlations\CorrelationService;
use ThreatSuite\Modules\Evidence\EvidenceRepository;
use ThreatSuite\Modules\Evidence\EvidenceVaultService;
use ThreatSuite\Modules\IOCVault\IocVaultService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

class EnvelopeXService
{
    public function __construct(
        private readonly EnvelopeXParser $parser,
        private readonly EnvelopeXRepository $repo,
        private readonly EvidenceVaultService $vault,
        private readonly EvidenceRepository $evidenceRepo,
        private readonly CaseService $caseService,
        private readonly CaseRepository $caseRepo,
        private readonly IocVaultService $iocVault,
        private readonly CorrelationService $correlations,
        private readonly RbacService $rbac,
        private readonly AuditService $audit,
        private readonly Config $config
    ) {
    }

    /** @param array<string, mixed>|null $uploadedFile */
    public function ingestAndAnalyze(
        AuthContext $ctx,
        int $caseId,
        ?array $uploadedFile,
        ?string $rawHeadersText,
        Request $request
    ): string {
        $case = $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'analysis.run', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;

        if ($uploadedFile !== null && ($uploadedFile['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $intake = $this->vault->ingestUploadedFile($ctx, $caseId, $uploadedFile, 'envelopex', $request);
            $artifactId = $intake['artifact_id'];
            $artifactUid = $intake['artifact_uid'];
        } elseif ($rawHeadersText !== null && trim($rawHeadersText) !== '') {
            // Quarantine pasted raw headers as a .txt artifact inside Evidence Vault (EX-02)
            $tmp = tempnam(sys_get_temp_dir(), 'ts_hdr_');
            if ($tmp === false) {
                throw new ValidationException('Unable to stage raw headers for quarantine.');
            }
            file_put_contents($tmp, $rawHeadersText);
            try {
                $intake = $this->vault->ingestUploadedFile($ctx, $caseId, [
                    'name' => 'raw-headers-' . gmdate('Ymd-His') . '.txt',
                    'tmp_name' => $tmp,
                    'size' => filesize($tmp) ?: 0,
                    'error' => UPLOAD_ERR_OK,
                ], 'envelopex', $request);
                $artifactId = $intake['artifact_id'];
                $artifactUid = $intake['artifact_uid'];
            } finally {
                @unlink($tmp);
            }
        } else {
            throw new ValidationException('Upload an .eml file or paste raw email headers to analyze.');
        }

        $artifact = $this->evidenceRepo->findByUidForOrg($artifactUid, $orgId);
        if ($artifact === null) {
            throw new NotFoundException('Quarantined artifact not found.');
        }

        $quarantineRoot = realpath($this->config->resolvePath((string) $this->config->get('app.storage.quarantine', 'storage/quarantine')));
        $filePath = $quarantineRoot . '/' . ltrim((string) $artifact['storage_key'], '/');

        $result = $this->parser->parseFile($filePath, [
            'organization_id' => $orgId,
            'case_id' => $caseId,
            'artifact_id' => $artifactId,
        ]);

        $this->repo->recordParserRun(
            $orgId,
            $artifactId,
            $caseId,
            $this->parser->moduleKey(),
            $this->parser->parserVersion(),
            $result->status,
            $result->durationMs,
            $result->qualityMetrics,
            $result->errors !== [] ? 'PARTIAL_MIME_WARNING' : null
        );

        $analysisUid = AuditService::uuidV4();
        $data = $result->structuredData;
        $now = gmdate('Y-m-d H:i:s');

        $this->repo->saveAnalysis([
            'analysis_uid' => $analysisUid,
            'organization_id' => $orgId,
            'case_id' => $caseId,
            'artifact_id' => $artifactId,
            'parser_version' => $result->parserVersion,
            'subject' => mb_substr((string) ($data['subject'] ?? ''), 0, 500),
            'from_address' => $data['from']['email'] ?? null,
            'sender_domain' => $data['from']['domain'] ?? null,
            'return_path' => $data['return_path']['email'] ?? null,
            'reply_to' => $data['reply_to']['email'] ?? null,
            'message_id' => mb_substr((string) ($data['message_id'] ?? ''), 0, 320) ?: null,
            'auth_summary' => $data['auth_summary'] ?? [],
            'headers' => $data['headers'] ?? [],
            'received_hops' => $data['received_hops'] ?? [],
            'urls' => $data['urls'] ?? [],
            'attachments' => $data['attachments'] ?? [],
            'ips' => $data['ips'] ?? [],
            'findings' => $result->findings,
            'analyzed_by' => $ctx->userId,
            'analyzed_at' => $now,
        ]);

        // Run local read-only correlation check against IOCVault & historical sightings
        $corrInputs = [];
        foreach ($result->sightings as $s) {
            $corrInputs[] = ['type' => $s->indicatorType, 'value' => $s->originalValue, 'context' => $s->fieldContext];
        }
        $this->correlations->correlateCaseIndicators($ctx, $caseId, $artifactId, 'envelopex', $corrInputs, $request);

        $this->caseRepo->recordEvent($caseId, $orgId, $ctx->userId, 'envelopex.analyzed', "EnvelopeX parsed {$artifact['original_filename']}", [
            'analysis_uid' => $analysisUid,
            'urls_found' => count($data['urls'] ?? []),
            'attachments_found' => count($data['attachments'] ?? []),
        ]);

        // Mask email address local part in audit payload per EnvelopeX privacy rules
        $maskedFrom = !empty($data['from']['domain']) ? ('***@' . $data['from']['domain']) : null;
        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'envelopex',
            'envelopex.parse',
            $result->status === 'failed' ? 'failure' : 'success',
            $request,
            'envelopex_analysis',
            $analysisUid,
            $caseId,
            $artifactId,
            [
                'parser_version' => $result->parserVersion,
                'sender_masked' => $maskedFrom,
                'urls_extracted' => count($data['urls'] ?? []),
                'attachments_inventoried' => count($data['attachments'] ?? []),
            ],
            null,
            $ctx->sessionRef
        );

        return $analysisUid;
    }

    /** @param list<array{type: string, value: string, context: string}> $selectedIndicators */
    public function promoteIndicatorsToIocVault(AuthContext $ctx, string $analysisUid, array $selectedIndicators, Request $request): int
    {
        $this->rbac->requirePermission($ctx, 'iocs.create', $request, 'envelopex_analysis', $analysisUid);
        $orgId = (int) $ctx->organizationId;
        $analysis = $this->repo->findByUidForOrg($analysisUid, $orgId);
        if ($analysis === null) {
            throw new NotFoundException('EnvelopeX analysis not found.');
        }

        $caseId = (int) $analysis['case_id'];
        $artifactId = (int) $analysis['artifact_id'];
        $this->caseService->getAuthorizedCase($ctx, $caseId, $request);

        $dtos = [];
        $now = gmdate('Y-m-d H:i:s');
        foreach ($selectedIndicators as $item) {
            $dtos[] = new \ThreatSuite\Contracts\IocSightingDto(
                $orgId,
                $caseId,
                $artifactId,
                'envelopex',
                $item['type'],
                $item['value'],
                $item['value'],
                $item['context'],
                $now
            );
        }

        $added = $this->iocVault->recordSightings($dtos, $ctx->userId);
        $this->correlations->correlateCaseIndicators($ctx, $caseId, $artifactId, 'envelopex', $selectedIndicators, $request);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'envelopex',
            'envelopex.promote_iocs',
            'success',
            $request,
            'envelopex_analysis',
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
