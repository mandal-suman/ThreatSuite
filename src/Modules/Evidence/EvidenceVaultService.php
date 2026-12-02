<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Evidence;

use RuntimeException;
use ThreatSuite\Core\Config;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Organization\OrganizationRepository;
use ThreatSuite\Modules\Organization\OrganizationService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

class EvidenceVaultService
{
    public function __construct(
        private readonly EvidenceRepository $repo,
        private readonly EvidenceValidator $validator,
        private readonly CaseService $caseService,
        private readonly CaseRepository $caseRepo,
        private readonly OrganizationService $orgService,
        private readonly OrganizationRepository $orgRepo,
        private readonly RbacService $rbac,
        private readonly AuditService $audit,
        private readonly Config $config
    ) {
    }

    /**
     * Quarantine uploaded evidence outside webroot, compute SHA-256 before parsing, and record custody.
     *
     * @param array<string, mixed> $uploadedFile
     * @return array{artifact_id: int, artifact_uid: string, sha256: string, is_duplicate: bool}
     */
    public function ingestUploadedFile(
        AuthContext $ctx,
        int $caseId,
        array $uploadedFile,
        string $originModule,
        Request $request
    ): array {
        $case = $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'artifacts.upload', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;

        $errorCode = (int) ($uploadedFile['error'] ?? UPLOAD_ERR_NO_FILE);
        if ($errorCode !== UPLOAD_ERR_OK) {
            throw new ValidationException('File upload failed (error code ' . $errorCode . ').', ['artifact' => 'Please select a valid evidence file to upload.']);
        }

        $tmpPath = (string) ($uploadedFile['tmp_name'] ?? '');
        $submittedName = (string) ($uploadedFile['name'] ?? 'evidence.txt');
        $fileSize = (int) ($uploadedFile['size'] ?? 0);

        $orgSettings = $this->orgService->getEffectiveSettings($orgId);
        $maxBytes = (int) ($orgSettings['max_upload_bytes'] ?? 10485760);
        $orgExts = array_filter(array_map('trim', explode(',', (string) ($orgSettings['allowed_file_types'] ?? 'eml,log,txt,csv,json'))));
        $allowedMimes = (array) $this->config->get('security.evidence.allowed_mime_types', ['text/plain']);

        $validated = $this->validator->validateFile($submittedName, $tmpPath, $fileSize, $maxBytes, $orgExts, $allowedMimes);

        $sha256 = hash_file('sha256', $tmpPath);
        if ($sha256 === false) {
            throw new RuntimeException('Failed to calculate SHA-256 digest during evidence intake.');
        }

        $existingDup = $this->repo->findFirstBySha256ForOrg($sha256, $orgId);
        $isDuplicate = $existingDup !== null;

        $org = $this->orgRepo->findById($orgId);
        $orgUid = (string) ($org['org_uid'] ?? 'org_' . $orgId);
        $subDir = sprintf('%s/%s/%s', $orgUid, gmdate('Y'), gmdate('m'));
        $quarantineRoot = $this->config->resolvePath((string) $this->config->get('app.storage.quarantine', 'storage/quarantine'));
        $targetDir = $quarantineRoot . '/' . $subDir;
        if (!is_dir($targetDir) && !mkdir($targetDir, 0750, true) && !is_dir($targetDir)) {
            throw new RuntimeException('Unable to prepare quarantine storage directory.');
        }

        $artifactUid = AuditService::uuidV4();
        $storageKey = $subDir . '/' . bin2hex(random_bytes(16)) . '.vault';
        $destPath = $quarantineRoot . '/' . $storageKey;

        if (!move_uploaded_file($tmpPath, $destPath)) {
            if (!copy($tmpPath, $destPath)) {
                throw new RuntimeException('Failed to quarantine uploaded artifact.');
            }
            @unlink($tmpPath);
        }
        @chmod($destPath, 0640);

        // Verify written bytes match intake hash
        $writtenHash = hash_file('sha256', $destPath);
        if ($writtenHash === false || !hash_equals($sha256, $writtenHash)) {
            @unlink($destPath);
            throw new RuntimeException('Quarantine write verification failed.');
        }

        $retentionDays = max(7, (int) ($orgSettings['evidence_retention_days'] ?? 365));
        $retentionExpiresAt = gmdate('Y-m-d H:i:s', time() + ($retentionDays * 86400));
        $now = gmdate('Y-m-d H:i:s');

        $artifactType = match ($validated['extension']) {
            'eml' => 'email_eml',
            'log', 'txt' => 'log_text',
            'csv' => 'structured_csv',
            'json' => 'structured_json',
            default => 'generic_text',
        };

        $artifactId = $this->repo->createArtifact([
            'artifact_uid' => $artifactUid,
            'organization_id' => $orgId,
            'case_id' => $caseId,
            'origin_module' => $originModule,
            'artifact_type' => $artifactType,
            'original_filename' => $validated['original_filename'],
            'storage_key' => $storageKey,
            'file_size' => $validated['file_size'],
            'mime_type_detected' => $validated['mime_type'],
            'sha256_hash' => $sha256,
            'is_duplicate_content' => $isDuplicate,
            'duplicate_of_artifact_id' => $isDuplicate ? (int) $existingDup['id'] : null,
            'uploaded_by' => $ctx->userId,
            'ingested_at' => $now,
            'parser_status' => 'not_applicable',
            'retention_expires_at' => $retentionExpiresAt,
        ]);

        $this->repo->recordCustodyEvent($orgId, $artifactId, $caseId, $ctx->userId, 'intake', $sha256, [
            'original_filename' => $validated['original_filename'],
            'file_size' => $validated['file_size'],
            'mime_type_detected' => $validated['mime_type'],
            'is_duplicate_content' => $isDuplicate,
        ]);

        $this->caseRepo->recordEvent($caseId, $orgId, $ctx->userId, 'artifact.uploaded', "Evidence quarantined: {$validated['original_filename']}", [
            'artifact_uid' => $artifactUid,
            'sha256' => $sha256,
            'size' => $validated['file_size'],
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'evidence_vault',
            'artifact.upload',
            'success',
            $request,
            'artifact',
            $artifactUid,
            $caseId,
            $artifactId,
            [
                'original_filename' => $validated['original_filename'],
                'file_size' => $validated['file_size'],
                'sha256' => $sha256,
                'mime_type' => $validated['mime_type'],
                'is_duplicate' => $isDuplicate,
            ],
            null,
            $ctx->sessionRef
        );

        return [
            'artifact_id' => $artifactId,
            'artifact_uid' => $artifactUid,
            'sha256' => $sha256,
            'is_duplicate' => $isDuplicate,
        ];
    }

    /** @return array{verified: bool, expected_sha256: string, actual_sha256: ?string} */
    public function verifyIntegrity(AuthContext $ctx, string $artifactUid, Request $request): array
    {
        $artifact = $this->getAuthorizedArtifact($ctx, $artifactUid, 'artifacts.verify', $request);
        $orgId = (int) $ctx->organizationId;
        $artifactId = (int) $artifact['id'];
        $caseId = (int) $artifact['case_id'];
        $expected = (string) $artifact['sha256_hash'];

        $path = $this->resolveSafeQuarantinePath((string) $artifact['storage_key']);
        $actual = is_file($path) ? hash_file('sha256', $path) : false;
        $verified = is_string($actual) && hash_equals($expected, $actual);

        $this->repo->updateIntegrity($artifactId, $orgId, $verified ? 'verified' : 'mismatch');
        $eventType = $verified ? 'integrity_verify' : 'integrity_mismatch';

        $this->repo->recordCustodyEvent($orgId, $artifactId, $caseId, $ctx->userId, $eventType, is_string($actual) ? $actual : 'MISSING_FILE', [
            'expected_sha256' => $expected,
            'actual_sha256' => $actual ?: null,
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'evidence_vault',
            $verified ? 'artifact.verify_ok' : 'artifact.verify_mismatch',
            $verified ? 'success' : 'failure',
            $request,
            'artifact',
            $artifactUid,
            $caseId,
            $artifactId,
            ['expected_sha256' => $expected, 'actual_sha256' => $actual ?: null],
            $verified ? null : 'INTEGRITY_MISMATCH',
            $ctx->sessionRef
        );

        return [
            'verified' => $verified,
            'expected_sha256' => $expected,
            'actual_sha256' => is_string($actual) ? $actual : null,
        ];
    }

    /** @return array{artifact: array<string, mixed>, file_path: string} */
    public function prepareAuthorizedDownload(AuthContext $ctx, string $artifactUid, Request $request): array
    {
        $artifact = $this->getAuthorizedArtifact($ctx, $artifactUid, 'artifacts.download', $request);
        $orgId = (int) $ctx->organizationId;
        $artifactId = (int) $artifact['id'];
        $caseId = (int) $artifact['case_id'];

        $path = $this->resolveSafeQuarantinePath((string) $artifact['storage_key']);
        if (!is_file($path)) {
            throw new NotFoundException('Quarantined evidence file is missing from storage.');
        }

        $actual = hash_file('sha256', $path);
        if (!is_string($actual) || !hash_equals((string) $artifact['sha256_hash'], $actual)) {
            $this->repo->updateIntegrity($artifactId, $orgId, 'mismatch');
            $this->repo->recordCustodyEvent($orgId, $artifactId, $caseId, $ctx->userId, 'integrity_mismatch', (string) ($actual ?: ''), [
                'during' => 'download',
            ]);
            $this->audit->record(
                $orgId,
                $ctx->userId,
                'user',
                $ctx->roleSnapshot(),
                'evidence_vault',
                'artifact.download_blocked_mismatch',
                'failure',
                $request,
                'artifact',
                $artifactUid,
                $caseId,
                $artifactId,
                ['expected_sha256' => $artifact['sha256_hash'], 'actual_sha256' => $actual ?: null],
                'INTEGRITY_MISMATCH',
                $ctx->sessionRef
            );
            throw new ValidationException('Integrity mismatch detected during pre-download SHA-256 verification. Download aborted.');
        }

        $this->repo->recordCustodyEvent($orgId, $artifactId, $caseId, $ctx->userId, 'download', $actual);
        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'evidence_vault',
            'artifact.download',
            'success',
            $request,
            'artifact',
            $artifactUid,
            $caseId,
            $artifactId,
            ['original_filename' => $artifact['original_filename'], 'sha256' => $actual],
            null,
            $ctx->sessionRef
        );

        return ['artifact' => $artifact, 'file_path' => $path];
    }

    /** @return array{artifact: array<string, mixed>, preview_text: string, truncated: bool, custody_events: list<array<string, mixed>>} */
    public function getSafePreview(AuthContext $ctx, string $artifactUid, Request $request): array
    {
        $artifact = $this->getAuthorizedArtifact($ctx, $artifactUid, 'artifacts.view', $request);
        $orgId = (int) $ctx->organizationId;
        $artifactId = (int) $artifact['id'];
        $caseId = (int) $artifact['case_id'];

        $path = $this->resolveSafeQuarantinePath((string) $artifact['storage_key']);
        $maxPreview = (int) $this->config->get('security.evidence.max_preview_bytes', 262144);
        $raw = is_file($path) ? (file_get_contents($path, false, null, 0, $maxPreview + 1) ?: '') : '';
        $truncated = strlen($raw) > $maxPreview;
        if ($truncated) {
            $raw = substr($raw, 0, $maxPreview);
        }

        // Scrub invalid UTF-8 sequences and strip NUL bytes so rendering escaped text is always safe
        $cleanText = str_replace("\0", '', $raw);
        $cleanText = mb_convert_encoding($cleanText, 'UTF-8', 'UTF-8');

        $this->repo->recordCustodyEvent($orgId, $artifactId, $caseId, $ctx->userId, 'view_preview', (string) $artifact['sha256_hash'], [
            'truncated' => $truncated,
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'evidence_vault',
            'artifact.view',
            'success',
            $request,
            'artifact',
            $artifactUid,
            $caseId,
            $artifactId,
            ['original_filename' => $artifact['original_filename']],
            null,
            $ctx->sessionRef
        );

        return [
            'artifact' => $artifact,
            'preview_text' => $cleanText,
            'truncated' => $truncated,
            'custody_events' => $this->repo->listCustodyEvents($artifactId, $orgId),
        ];
    }

    public function toggleLegalHold(AuthContext $ctx, string $artifactUid, bool $hold, Request $request): void
    {
        $artifact = $this->getAuthorizedArtifact($ctx, $artifactUid, 'artifacts.hold', $request);
        $orgId = (int) $ctx->organizationId;
        $artifactId = (int) $artifact['id'];
        $caseId = (int) $artifact['case_id'];

        $this->repo->setLegalHold($artifactId, $orgId, $hold);
        $this->repo->recordCustodyEvent($orgId, $artifactId, $caseId, $ctx->userId, $hold ? 'hold_applied' : 'hold_released', (string) $artifact['sha256_hash']);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'evidence_vault',
            $hold ? 'artifact.legal_hold_apply' : 'artifact.legal_hold_release',
            'success',
            $request,
            'artifact',
            $artifactUid,
            $caseId,
            $artifactId,
            ['legal_hold' => $hold],
            null,
            $ctx->sessionRef
        );
    }

    /** @return array<string, mixed> */
    public function buildCaseManifest(AuthContext $ctx, int $caseId, Request $request): array
    {
        $case = $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'artifacts.view', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;

        $artifacts = $this->repo->listForCase($caseId, $orgId);
        $entries = [];
        foreach ($artifacts as $a) {
            $entries[] = [
                'artifact_uid' => $a['artifact_uid'],
                'original_filename' => $a['original_filename'],
                'artifact_type' => $a['artifact_type'],
                'mime_type_detected' => $a['mime_type_detected'],
                'file_size_bytes' => (int) $a['file_size'],
                'sha256_hash' => $a['sha256_hash'],
                'integrity_status' => $a['integrity_status'],
                'last_verified_at_utc' => $a['last_verified_at'],
                'ingested_at_utc' => $a['ingested_at'],
                'uploader_name' => $a['uploader_name'],
                'legal_hold' => ((int) $a['legal_hold']) === 1,
            ];
        }

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'evidence_vault',
            'artifact.manifest_export',
            'success',
            $request,
            'case',
            (string) $case['case_key'],
            $caseId,
            null,
            ['artifact_count' => count($entries)],
            null,
            $ctx->sessionRef
        );

        return [
            'generated_at_utc' => gmdate('Y-m-d\TH:i:s\Z'),
            'organization_id' => $orgId,
            'case_key' => $case['case_key'],
            'case_title' => $case['title'],
            'artifact_count' => count($entries),
            'artifacts' => $entries,
        ];
    }

    /** @return array<string, mixed> */
    private function getAuthorizedArtifact(AuthContext $ctx, string $artifactUid, string $permission, Request $request): array
    {
        if ($ctx->organizationId === null) {
            throw new NotFoundException('Artifact not found.');
        }
        $artifact = $this->repo->findByUidForOrg($artifactUid, $ctx->organizationId);
        if ($artifact === null) {
            throw new NotFoundException('Evidence artifact not found in the active organization.');
        }

        $this->caseService->getAuthorizedCase($ctx, (int) $artifact['case_id'], $request);
        $this->rbac->requirePermission($ctx, $permission, $request, 'artifact', $artifactUid, (int) $artifact['case_id']);

        return $artifact;
    }

    private function resolveSafeQuarantinePath(string $storageKey): string
    {
        $root = realpath($this->config->resolvePath((string) $this->config->get('app.storage.quarantine', 'storage/quarantine')));
        if ($root === false) {
            throw new RuntimeException('Quarantine storage root does not exist.');
        }
        $cleanKey = ltrim(str_replace(['..', "\0"], '', $storageKey), '/');
        $fullPath = $root . '/' . $cleanKey;
        $dirReal = realpath(dirname($fullPath));
        if ($dirReal === false || (!str_starts_with($dirReal, $root . '/') && $dirReal !== $root)) {
            throw new RuntimeException('Invalid quarantine storage path.');
        }
        return $fullPath;
    }
}
