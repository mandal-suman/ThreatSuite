<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Contracts\RelationshipDto;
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
use ThreatSuite\Modules\Findings\WorkbenchEmitter;
use ThreatSuite\Modules\Organization\OrganizationRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

class EmailIngestionService
{
    public function __construct(
        private readonly SubmissionRepository $submissions,
        private readonly EnvelopeXRepository $legacyRepo,
        private readonly EmailParserService $parser,
        private readonly HeaderAnalysisService $headerAnalyzer,
        private readonly XHeaderAnalysisService $xHeaderAnalyzer,
        private readonly SMTPTraceService $smtpTrace,
        private readonly AuthenticationService $authEngine,
        private readonly BodyAnalysisService $bodyAnalyzer,
        private readonly URLExtractionService $urlExtractor,
        private readonly AttachmentAnalysisService $attachmentAnalyzer,
        private readonly IndicatorExtractionService $indicatorExtractor,
        private readonly ClassificationService $classifier,
        private readonly EvidenceVaultService $vault,
        private readonly EvidenceRepository $evidenceRepo,
        private readonly CaseService $caseService,
        private readonly CaseRepository $caseRepo,
        private readonly OrganizationRepository $orgRepo,
        private readonly CorrelationService $correlations,
        private readonly RbacService $rbac,
        private readonly AuditService $audit,
        private readonly Config $config,
        private readonly ?WebhookService $webhooks = null,
        private readonly ?WorkbenchEmitter $emitter = null
    ) {
    }

    /**
     * Ingest single or multiple uploaded .eml files, pasted headers, raw MIME source, or an existing vault artifact.
     *
     * @param list<array<string, mixed>> $uploadedFiles
     * @return list<string> List of created submission UIDs
     */
    public function ingestBatchOrSingle(
        AuthContext $ctx,
        int $caseId,
        array $uploadedFiles,
        string $rawHeadersText,
        string $rawMimeText,
        ?string $existingArtifactUid,
        string $sourceTypeOverride,
        bool $enableLiveDns,
        Request $request
    ): array {
        $case = $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'analysis.run', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;
        $uids = [];

        // 1. Existing Evidence Vault artifact
        if ($existingArtifactUid !== null && trim($existingArtifactUid) !== '') {
            $art = $this->evidenceRepo->findByUidForOrg(trim($existingArtifactUid), $orgId);
            if ($art === null) {
                throw new NotFoundException('Selected Evidence Vault artifact was not found.');
            }
            $this->caseService->getAuthorizedCase($ctx, (int) $art['case_id'], $request);
            $uids[] = $this->createAndExecuteForArtifact(
                $ctx,
                (int) $art['case_id'],
                (int) $art['id'],
                (string) $art['sha256_hash'],
                'existing_artifact',
                $enableLiveDns,
                $request
            );
            return $uids;
        }

        // 2. Uploaded .eml file(s)
        $validFiles = array_values(array_filter(
            $uploadedFiles,
            static fn (array $f): bool => ($f['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE
        ));
        if ($validFiles !== []) {
            foreach ($validFiles as $file) {
                $intake = $this->vault->ingestUploadedFile($ctx, $caseId, $file, 'envelopex', $request);
                $uids[] = $this->createAndExecuteForArtifact(
                    $ctx,
                    $caseId,
                    $intake['artifact_id'],
                    $intake['sha256'],
                    $sourceTypeOverride !== '' ? $sourceTypeOverride : 'eml_upload',
                    $enableLiveDns,
                    $request
                );
            }
            return $uids;
        }

        // 3. Raw MIME source or pasted raw RFC 5322 headers
        $rawText = trim($rawMimeText) !== '' ? $rawMimeText : $rawHeadersText;
        $isMimeSource = trim($rawMimeText) !== '';
        if (trim($rawText) !== '') {
            $uids[] = $this->ingestRawString(
                $ctx,
                $caseId,
                $rawText,
                ($isMimeSource ? 'raw-message-' : 'raw-headers-') . gmdate('Ymd-His') . ($isMimeSource ? '.eml' : '.txt'),
                $isMimeSource ? 'raw_mime' : 'raw_headers',
                $enableLiveDns,
                $request
            );
            return $uids;
        }

        throw new ValidationException('Upload one or more .eml files, select an Evidence Vault artifact, or paste raw email headers/MIME source.');
    }

    /** Programmatic ingestion entrypoint for M365 / Gmail / Employee Reporting Portal connectors. */
    public function ingestRawString(
        AuthContext $ctx,
        int $caseId,
        string $rawEmail,
        string $suggestedFilename,
        string $sourceType,
        bool $enableLiveDns,
        Request $request
    ): string {
        $tmp = tempnam(sys_get_temp_dir(), 'ts_ex_');
        if ($tmp === false) {
            throw new ValidationException('Unable to stage email content for quarantine.');
        }
        file_put_contents($tmp, $rawEmail);
        try {
            $intake = $this->vault->ingestUploadedFile($ctx, $caseId, [
                'name' => $suggestedFilename,
                'tmp_name' => $tmp,
                'size' => filesize($tmp) ?: 0,
                'error' => UPLOAD_ERR_OK,
            ], 'envelopex', $request);
        } finally {
            @unlink($tmp);
        }

        return $this->createAndExecuteForArtifact(
            $ctx,
            $caseId,
            $intake['artifact_id'],
            $intake['sha256'],
            $sourceType,
            $enableLiveDns,
            $request
        );
    }

    public function reprocessSubmission(AuthContext $ctx, string $submissionUid, bool $enableLiveDns, Request $request): void
    {
        $orgId = (int) $ctx->organizationId;
        $sub = $this->submissions->findByUidForOrg($submissionUid, $orgId);
        if ($sub === null) {
            throw new NotFoundException('EnvelopeX submission not found.');
        }
        $this->caseService->getAuthorizedCase($ctx, (int) $sub['case_id'], $request);
        $this->rbac->requirePermission($ctx, 'analysis.run', $request, 'email_submission', $submissionUid, (int) $sub['case_id']);

        $jobUid = $this->submissions->enqueueJob(
            $orgId,
            (int) $sub['id'],
            'reprocess',
            hash('sha256', 'reprocess|' . $submissionUid . '|' . microtime(true))
        );
        $this->submissions->recordEvent($orgId, (int) $sub['id'], $ctx->userId, 'submission.reprocess', 'Reprocessing email pipeline');
        $this->audit->record($orgId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.reprocess', 'success', $request, 'email_submission', $submissionUid, (int) $sub['case_id']);

        $this->executePipeline((int) $sub['id'], $orgId, $jobUid, $ctx, $request, $enableLiveDns, true);
    }

    private function createAndExecuteForArtifact(
        AuthContext $ctx,
        int $caseId,
        int $artifactId,
        string $sha256,
        string $sourceType,
        bool $enableLiveDns,
        Request $request
    ): string {
        $orgId = (int) $ctx->organizationId;
        $existingDup = $this->submissions->findDuplicateBySha256($orgId, $sha256);
        $subUid = AuditService::uuidV4();

        $submissionId = $this->submissions->createSubmission([
            'submission_uid' => $subUid,
            'organization_id' => $orgId,
            'case_id' => $caseId,
            'artifact_id' => $artifactId,
            'source_type' => $sourceType,
            'processing_status' => 'queued',
            'is_duplicate' => $existingDup !== null,
            'duplicate_of_submission_id' => $existingDup !== null ? (int) $existingDup['id'] : null,
            'assigned_analyst_id' => $ctx->userId,
            'parser_version' => EmailParserService::VERSION,
            'sha256_hash' => $sha256,
            'created_by' => $ctx->userId,
        ]);

        $jobUid = $this->submissions->enqueueJob(
            $orgId,
            $submissionId,
            'full_parse',
            hash('sha256', 'full_parse|' . $orgId . '|' . $submissionId)
        );
        $this->submissions->recordEvent($orgId, $submissionId, $ctx->userId, 'submission.created', "Ingested via {$sourceType}" . ($existingDup ? ' (duplicate SHA-256 matched prior submission)' : ''));

        $this->executePipeline($submissionId, $orgId, $jobUid, $ctx, $request, $enableLiveDns, false);

        return $subUid;
    }

    /** Execute full deterministic forensic pipeline (callable from web request or CLI worker). */
    public function executePipeline(
        int $submissionId,
        int $organizationId,
        string $jobUid,
        ?AuthContext $ctx = null,
        ?Request $request = null,
        bool $enableLiveDns = true,
        bool $isReprocess = false
    ): void {
        $this->submissions->markJobRunning($organizationId, $jobUid, $ctx !== null ? 'web' : 'cli-worker');
        $startHr = hrtime(true);

        $sub = $this->submissions->findByIdForOrg($submissionId, $organizationId);
        if ($sub === null) {
            $this->submissions->markJobFailed($organizationId, $jobUid, 'Submission row disappeared.');
            return;
        }

        $artifact = $this->evidenceRepo->findByIdForOrg((int) $sub['artifact_id'], $organizationId);
        if ($artifact === null) {
            $this->submissions->markJobFailed($organizationId, $jobUid, 'Quarantined evidence artifact missing.');
            return;
        }

        $quarantineRoot = realpath($this->config->resolvePath((string) $this->config->get('app.storage.quarantine', 'storage/quarantine')));
        $filePath = $quarantineRoot . '/' . ltrim((string) $artifact['storage_key'], '/');
        $rawBytes = @file_get_contents($filePath);
        if (!is_string($rawBytes)) {
            $this->submissions->markJobFailed($organizationId, $jobUid, 'Unable to read quarantined email bytes.');
            return;
        }

        if ($isReprocess) {
            $this->submissions->clearDerivedChildrenForReprocess($organizationId, $submissionId);
        }

        try {
            $parsed = $this->parser->parseRaw($rawBytes);
            $identity = $this->headerAnalyzer->analyze($parsed);
            $xHeaderRes = $this->xHeaderAnalyzer->analyze($parsed->headers);
            $trustedRelays = $this->submissions->listTrustedRelays($organizationId);
            $smtpRes = $this->smtpTrace->analyze($parsed->headers, $trustedRelays, false);

            $authRes = $this->authEngine->evaluate($parsed, $identity, $smtpRes['originating_ip'], $rawBytes, $enableLiveDns);
            $bodyRes = $this->bodyAnalyzer->analyze($parsed->plainBody, $parsed->htmlBody);
            $urlRes = $this->urlExtractor->extractAndAnalyze($parsed->plainBody, $parsed->htmlBody, $parsed->mimeParts);

            $org = $this->orgRepo->findById($organizationId);
            $orgUid = (string) ($org['org_uid'] ?? 'org_' . $organizationId);
            $attRes = $this->attachmentAnalyzer->processAndQuarantine($organizationId, $orgUid, $parsed->rawAttachments);

            $allFindings = array_merge(
                $identity['findings'],
                $xHeaderRes['findings'],
                $smtpRes['findings'],
                $authRes['findings'],
                $bodyRes['findings'],
                $urlRes['findings'],
                $attRes['findings']
            );

            $risk = $this->classifier->assessExplainableRisk($allFindings);

            // Persist all normalized child entities
            $this->submissions->insertHeaders($organizationId, $submissionId, $xHeaderRes['annotated_headers']);
            $this->submissions->insertReceivedHops($organizationId, $submissionId, $smtpRes['hops']);
            $this->submissions->insertAuthResults($organizationId, $submissionId, $authRes['results']);
            $this->submissions->insertMimeParts($organizationId, $submissionId, $parsed->mimeParts);
            $this->submissions->insertUrls($organizationId, $submissionId, $urlRes['urls']);
            foreach ($attRes['attachments'] as $att) {
                $this->submissions->insertAttachmentWithAnalysis($organizationId, $submissionId, $att, $att['static_analysis']);
            }
            $this->submissions->insertFindings($organizationId, $submissionId, (int) $sub['artifact_id'], $allFindings);

            $elapsedMs = (int) round((hrtime(true) - $startHr) / 1_000_000);
            $errorSummary = $parsed->parseWarnings !== [] ? mb_substr(implode(' | ', $parsed->parseWarnings), 0, 500) : null;

            $this->submissions->updateParsedSummary($organizationId, $submissionId, [
                'processing_status' => $parsed->status,
                'parser_version' => EmailParserService::VERSION,
                'subject' => $parsed->subject !== null ? mb_substr($parsed->subject, 0, 500) : null,
                'from_display_name' => $identity['from']['display_name'] !== null ? mb_substr($identity['from']['display_name'], 0, 255) : null,
                'from_address' => $identity['from']['email'],
                'sender_domain' => $identity['from']['domain'],
                'sender_header_address' => $identity['sender']['email'],
                'return_path' => $identity['return_path']['email'],
                'reply_to' => $identity['reply_to']['email'],
                'to_addresses' => $identity['to_raw'],
                'cc_addresses' => $identity['cc_raw'],
                'message_id' => $parsed->messageId !== null ? mb_substr($parsed->messageId, 0, 320) : null,
                'in_reply_to' => $parsed->inReplyTo !== null ? mb_substr($parsed->inReplyTo, 0, 320) : null,
                'references_header' => $parsed->referencesHeader !== null ? mb_substr($parsed->referencesHeader, 0, 1024) : null,
                'message_date_utc' => $parsed->dateUtc,
                'mime_version' => $parsed->mimeVersion !== null ? mb_substr($parsed->mimeVersion, 0, 64) : null,
                'content_type' => $parsed->contentType !== null ? mb_substr($parsed->contentType, 0, 255) : null,
                'body_text_sha256' => $bodyRes['plain_text'] !== '' ? hash('sha256', $bodyRes['plain_text']) : null,
                'risk_score' => $risk['total_score'],
                'severity' => $risk['advisory_severity'],
                'error_summary' => $errorSummary,
                'processing_ms' => $elapsedMs,
            ]);

            $this->legacyRepo->recordParserRun(
                $organizationId,
                (int) $sub['artifact_id'],
                (int) $sub['case_id'],
                'envelopex',
                EmailParserService::VERSION,
                $parsed->status,
                $elapsedMs,
                [
                    'headers' => count($parsed->headers),
                    'hops' => count($smtpRes['hops']),
                    'urls' => count($urlRes['urls']),
                    'attachments' => count($attRes['attachments']),
                    'findings' => count($allFindings),
                    'risk_score' => $risk['total_score'],
                ],
                $errorSummary !== null ? 'PARTIAL_PARSE_NOTICE' : null
            );

            // Extract IOC sightings and invoke shared Correlation Engine
            $sightings = $this->indicatorExtractor->extractSightings(
                $organizationId,
                (int) $sub['case_id'],
                (int) $sub['artifact_id'],
                $identity,
                $smtpRes['candidate_ips'],
                $xHeaderRes['extracted_ips'],
                $urlRes['urls'],
                $attRes['attachments']
            );

            // Emit unified analysis_run, platform_findings, and platform_relationships
            if ($this->emitter !== null) {
                $artId = (int) $sub['artifact_id'];
                $run = $this->emitter->startRun(
                    $organizationId, (int) $sub['case_id'], $artId, 'envelopex',
                    EmailParserService::VERSION, null, $ctx?->userId, $ctx !== null ? 'user' : 'system', $request?->requestId()
                );
                foreach (array_slice($allFindings, 0, 100) as $ef) {
                    if (!is_array($ef)) {
                        continue;
                    }
                    $sev = strtolower((string) ($ef['severity'] ?? 'informational'));
                    $this->emitter->emitSimpleFinding(
                        $organizationId, (int) $sub['case_id'], $artId, $run['id'],
                        'envelopex',
                        ($ef['category'] ?? '') === 'authentication' ? 'parser' : 'heuristic',
                        (string) ($ef['code'] ?? 'EX-FINDING'),
                        (string) ($ef['title'] ?? 'Email finding'),
                        (string) ($ef['explanation'] ?? $ef['technical_result'] ?? 'EnvelopeX finding.'),
                        in_array($sev, ['informational', 'low', 'medium', 'high', 'critical'], true) ? $sev : 'informational',
                        isset($ef['confidence']) ? (int) $ef['confidence'] : null,
                        (string) ($ef['code'] ?? null) ?: null,
                        EmailParserService::VERSION,
                        isset($ef['observed_value']) ? (string) $ef['observed_value'] : null,
                        isset($ef['normalized_value']) ? (string) $ef['normalized_value'] : null,
                        'header',
                        (string) ($ef['source_location'] ?? 'message'),
                        'Email headers such as From and Received can be forged prior to trusted relays.'
                    );
                }
                foreach (array_slice($sightings, 0, 60) as $s) {
                    $relType = in_array($s->indicatorType, ['md5', 'sha1', 'sha256'], true)
                        ? RelationshipDto::TYPE_SHARES_HASH
                        : RelationshipDto::TYPE_EXTRACTED_FROM;
                    $targetId = $s->indicatorType === 'url' ? hash('sha256', $s->normalizedValue) : $s->normalizedValue;
                    $this->emitter->link(new RelationshipDto(
                        $organizationId, (int) $sub['case_id'],
                        'artifact', (string) ($artifact['artifact_uid'] ?? $artId),
                        $s->indicatorType, $targetId,
                        $relType, 'envelopex',
                        'Extracted from email (' . $s->fieldContext . ')',
                        $artId
                    ));
                }
                $this->emitter->finishRun(
                    $run['id'],
                    $parsed->status === 'failed' ? 'failed' : ($parsed->parseWarnings !== [] ? 'partial' : 'succeeded'),
                    count($parsed->headers), count($parsed->headers), count($parsed->parseWarnings), $elapsedMs
                );
            }
            if ($ctx !== null && $request !== null) {
                $corrInputs = [];
                foreach ($sightings as $s) {
                    $corrInputs[] = ['type' => $s->indicatorType, 'value' => $s->originalValue, 'context' => $s->fieldContext];
                }
                $this->correlations->correlateCaseIndicators($ctx, (int) $sub['case_id'], (int) $sub['artifact_id'], 'envelopex', $corrInputs, $request);

                $maskedFrom = !empty($identity['from']['domain']) ? ('***@' . $identity['from']['domain']) : null;
                $this->audit->record($organizationId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.parse', $parsed->status === 'failed' ? 'failure' : 'success', $request, 'email_submission', (string) $sub['submission_uid'], (int) $sub['case_id'], (int) $sub['artifact_id'], [
                    'parser_version' => EmailParserService::VERSION,
                    'sender_masked' => $maskedFrom,
                    'risk_score' => $risk['total_score'],
                    'findings_count' => count($allFindings),
                ]);
            }

            $this->caseRepo->recordEvent((int) $sub['case_id'], $organizationId, $ctx?->userId, 'envelopex.analyzed', "EnvelopeX v2 parsed {$artifact['original_filename']} (Risk: {$risk['total_score']}/100)", [
                'submission_uid' => $sub['submission_uid'],
                'urls' => count($urlRes['urls']),
                'attachments' => count($attRes['attachments']),
            ]);
            $this->submissions->recordEvent($organizationId, $submissionId, $ctx?->userId, 'pipeline.completed', "Pipeline completed ({$parsed->status}) in {$elapsedMs} ms; score={$risk['total_score']}/100");
            $this->submissions->markJobCompleted($organizationId, $jobUid);

            if ($this->webhooks !== null) {
                $this->webhooks->dispatchEvent($organizationId, 'submission.analyzed', [
                    'submission_uid' => $sub['submission_uid'],
                    'case_id' => (int) $sub['case_id'],
                    'risk_score' => $risk['total_score'],
                    'advisory_severity' => $risk['advisory_severity'],
                    'findings_count' => count($allFindings),
                ]);
            }
        } catch (\Throwable $e) {
            $this->submissions->markJobFailed($organizationId, $jobUid, $e->getMessage());
            $this->submissions->recordEvent($organizationId, $submissionId, $ctx?->userId, 'pipeline.failed', 'Pipeline exception: ' . mb_substr($e->getMessage(), 0, 300));
            throw $e;
        }
    }
}
