<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Auth\UserRepository;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\IOCVault\IocNormalizer;
use ThreatSuite\Modules\IOCVault\IocVaultService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

class ResolutionService
{
    public function __construct(
        private readonly Database $db,
        private readonly SubmissionRepository $submissions,
        private readonly CaseService $caseService,
        private readonly CaseRepository $caseRepo,
        private readonly UserRepository $users,
        private readonly IocVaultService $iocVault,
        private readonly RbacService $rbac,
        private readonly AuditService $audit,
        private readonly ?WebhookService $webhooks = null
    ) {
    }

    public function assignAnalyst(AuthContext $ctx, string $submissionUid, ?int $analystId, Request $request): void
    {
        $sub = $this->requireAuthorizedSubmission($ctx, $submissionUid, 'cases.assign', $request);
        $orgId = (int) $ctx->organizationId;

        if ($analystId !== null) {
            $member = $this->users->findActiveMembership($analystId, $orgId);
            if ($member === null) {
                throw new ValidationException('Assigned analyst is not an active member of this organization.');
            }
        }

        $this->db->execute(
            'UPDATE email_submissions SET assigned_analyst_id = ?, updated_at = ? WHERE id = ? AND organization_id = ?',
            [$analystId, gmdate('Y-m-d H:i:s'), (int) $sub['id'], $orgId]
        );
        $this->submissions->recordEvent($orgId, (int) $sub['id'], $ctx->userId, 'submission.assigned', $analystId !== null ? "Assigned to analyst #{$analystId}" : 'Unassigned analyst');
        $this->audit->record($orgId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.assign', 'success', $request, 'email_submission', $submissionUid, (int) $sub['case_id'], null, ['analyst_id' => $analystId]);
    }

    public function flagArtifact(
        AuthContext $ctx,
        string $submissionUid,
        string $indicatorType,
        string $indicatorValue,
        string $reason,
        string $evidenceRef,
        string $severity,
        int $confidence,
        bool $alsoRecordInIocVault,
        Request $request
    ): void {
        $sub = $this->requireAuthorizedSubmission($ctx, $submissionUid, 'cases.update', $request);
        $orgId = (int) $ctx->organizationId;
        $caseId = (int) $sub['case_id'];

        $reason = trim($reason);
        if (mb_strlen($reason) < 4) {
            throw new ValidationException('Provide an analytical reason when flagging an artifact indicator.');
        }

        $norm = IocNormalizer::normalize($indicatorType, $indicatorValue);
        if (!in_array($severity, ClassificationService::SEVERITIES, true)) {
            $severity = 'medium';
        }
        $confidence = max(0, min(100, $confidence));
        $now = gmdate('Y-m-d H:i:s');

        $this->db->execute(
            'INSERT INTO email_flagged_artifacts (
                flag_uid, organization_id, submission_id, case_id, indicator_type,
                indicator_value, normalized_value, reason, evidence_ref, severity, confidence, flagged_by, flagged_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE reason = VALUES(reason), severity = VALUES(severity), confidence = VALUES(confidence), flagged_by = VALUES(flagged_by), flagged_at = VALUES(flagged_at)',
            [
                AuditService::uuidV4(),
                $orgId,
                (int) $sub['id'],
                $caseId,
                $norm['type'],
                mb_substr($norm['original'], 0, 1024),
                mb_substr($norm['normalized'], 0, 768),
                mb_substr($reason, 0, 500),
                $evidenceRef !== '' ? mb_substr($evidenceRef, 0, 255) : null,
                $severity,
                $confidence,
                $ctx->userId,
                $now,
            ]
        );

        if ($alsoRecordInIocVault && $ctx->hasPermission('iocs.create')) {
            $threat = $severity === 'informational' ? 'info' : $severity;
            $this->iocVault->createManualIoc($ctx, [
                'indicator_type' => $norm['type'],
                'value' => $norm['original'],
                'threat_level' => $threat,
                'confidence' => $confidence,
                'tlp' => 'TLP:AMBER',
                'source_provider' => 'envelopex_flagged',
                'case_id' => $caseId,
                'tags' => 'envelopex,flagged',
                'analyst_notes' => $reason,
            ], $request);
        }

        $this->submissions->recordEvent($orgId, (int) $sub['id'], $ctx->userId, 'artifact.flagged', "Flagged {$norm['type']}: {$norm['normalized']}", ['severity' => $severity, 'reason' => $reason]);
        $this->audit->record($orgId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.flag_artifact', 'success', $request, 'email_submission', $submissionUid, $caseId, null, ['type' => $norm['type'], 'severity' => $severity]);
    }

    public function addNote(AuthContext $ctx, string $submissionUid, string $visibility, string $body, Request $request): void
    {
        $sub = $this->requireAuthorizedSubmission($ctx, $submissionUid, 'cases.update', $request);
        $orgId = (int) $ctx->organizationId;
        $body = trim($body);
        if ($body === '') {
            throw new ValidationException('Investigation note cannot be empty.');
        }
        $vis = $visibility === 'report_visible' ? 'report_visible' : 'internal';
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'INSERT INTO email_notes (organization_id, submission_id, author_user_id, visibility, body, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            [$orgId, (int) $sub['id'], $ctx->userId, $vis, $body, $now, $now]
        );
        $this->submissions->recordEvent($orgId, (int) $sub['id'], $ctx->userId, 'note.added', "Added {$vis} analyst note");
        $this->audit->record($orgId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.note_add', 'success', $request, 'email_submission', $submissionUid, (int) $sub['case_id']);
    }

    public function updateTags(AuthContext $ctx, string $submissionUid, string $tagsCsv, Request $request): void
    {
        $sub = $this->requireAuthorizedSubmission($ctx, $submissionUid, 'cases.update', $request);
        $orgId = (int) $ctx->organizationId;
        $subId = (int) $sub['id'];

        $tags = array_values(array_unique(array_filter(array_map(static fn (string $t): string => mb_substr(strtolower(trim($t)), 0, 64), explode(',', $tagsCsv)))));
        $this->db->execute('DELETE FROM email_tags WHERE organization_id = ? AND submission_id = ?', [$orgId, $subId]);
        $now = gmdate('Y-m-d H:i:s');
        foreach ($tags as $tag) {
            $this->db->execute(
                'INSERT INTO email_tags (organization_id, submission_id, tag, added_by, added_at) VALUES (?, ?, ?, ?, ?)',
                [$orgId, $subId, $tag, $ctx->userId, $now]
            );
        }
        $this->submissions->recordEvent($orgId, $subId, $ctx->userId, 'tags.updated', 'Updated tags: ' . (implode(', ', $tags) ?: 'none'));
        $this->audit->record($orgId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.tags_update', 'success', $request, 'email_submission', $submissionUid, (int) $sub['case_id'], null, ['tags' => $tags]);
    }

    public function linkCase(AuthContext $ctx, string $submissionUid, int $newCaseId, Request $request): void
    {
        $sub = $this->requireAuthorizedSubmission($ctx, $submissionUid, 'cases.update', $request);
        $orgId = (int) $ctx->organizationId;
        $targetCase = $this->caseService->getAuthorizedCase($ctx, $newCaseId, $request);

        $this->db->execute(
            'UPDATE email_submissions SET case_id = ?, updated_at = ? WHERE id = ? AND organization_id = ?',
            [$newCaseId, gmdate('Y-m-d H:i:s'), (int) $sub['id'], $orgId]
        );
        $this->submissions->recordEvent($orgId, (int) $sub['id'], $ctx->userId, 'case.linked', "Linked submission to case {$targetCase['case_key']}");
        $this->audit->record($orgId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.link_case', 'success', $request, 'email_submission', $submissionUid, $newCaseId);
    }

    public function resolveOrUpdateVerdict(
        AuthContext $ctx,
        string $submissionUid,
        string $verdict,
        ?string $classificationCode,
        string $severity,
        string $resolutionStatus,
        string $rationale,
        Request $request
    ): void {
        $sub = $this->requireAuthorizedSubmission($ctx, $submissionUid, 'cases.update', $request);
        $orgId = (int) $ctx->organizationId;
        $subId = (int) $sub['id'];

        if (!in_array($verdict, ClassificationService::VERDICTS, true)) {
            throw new ValidationException('Invalid verdict selected.');
        }
        if (!in_array($severity, ClassificationService::SEVERITIES, true)) {
            throw new ValidationException('Invalid severity selected.');
        }
        if (!in_array($resolutionStatus, ClassificationService::RESOLUTION_STATES, true)) {
            throw new ValidationException('Invalid resolution state selected.');
        }

        if ($resolutionStatus === 'reopened' && $sub['resolution_status'] === 'resolved') {
            $this->rbac->requirePermission($ctx, 'cases.reopen', $request, 'email_submission', $submissionUid, (int) $sub['case_id']);
        }
        if ($resolutionStatus === 'resolved') {
            $this->rbac->requirePermission($ctx, 'cases.close', $request, 'email_submission', $submissionUid, (int) $sub['case_id']);
        }

        $rationale = trim($rationale);
        if (mb_strlen($rationale) < 8) {
            throw new ValidationException('Provide an analytical rationale (min 8 characters) when changing verdict or resolving.');
        }

        $now = gmdate('Y-m-d H:i:s');
        $resolvedBy = $resolutionStatus === 'resolved' ? $ctx->userId : $sub['resolved_by'];
        $resolvedAt = $resolutionStatus === 'resolved' ? $now : ($resolutionStatus === 'reopened' ? null : $sub['resolved_at']);

        $this->db->transaction(function (Database $db) use ($orgId, $subId, $sub, $verdict, $classificationCode, $severity, $resolutionStatus, $rationale, $ctx, $now, $resolvedBy, $resolvedAt): void {
            $db->execute(
                'INSERT INTO email_verdicts (
                    verdict_uid, organization_id, submission_id, previous_verdict, new_verdict,
                    previous_classification, new_classification, severity, resolution_status, rationale, actor_user_id, changed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    AuditService::uuidV4(),
                    $orgId,
                    $subId,
                    $sub['verdict'],
                    $verdict,
                    $sub['classification_code'],
                    $classificationCode !== '' ? $classificationCode : null,
                    $severity,
                    $resolutionStatus,
                    $rationale,
                    $ctx->userId,
                    $now,
                ]
            );

            $db->execute(
                'UPDATE email_submissions SET
                    verdict = ?, classification_code = ?, severity = ?, resolution_status = ?,
                    resolved_by = ?, resolved_at = ?, updated_at = ?
                 WHERE id = ? AND organization_id = ?',
                [
                    $verdict,
                    $classificationCode !== '' ? $classificationCode : null,
                    $severity,
                    $resolutionStatus,
                    $resolvedBy,
                    $resolvedAt,
                    $now,
                    $subId,
                    $orgId,
                ]
            );
        });

        $this->submissions->recordEvent($orgId, $subId, $ctx->userId, 'verdict.updated', "Set verdict={$verdict}, status={$resolutionStatus}, severity={$severity}", [
            'classification' => $classificationCode,
            'rationale' => $rationale,
        ]);
        $this->caseRepo->recordEvent((int) $sub['case_id'], $orgId, $ctx->userId, 'envelopex.verdict', "EnvelopeX submission marked {$verdict} ({$resolutionStatus})", ['submission_uid' => $submissionUid]);
        $this->audit->record($orgId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.verdict_change', 'success', $request, 'email_submission', $submissionUid, (int) $sub['case_id'], null, [
            'previous_verdict' => $sub['verdict'],
            'new_verdict' => $verdict,
            'resolution_status' => $resolutionStatus,
        ]);

        if ($this->webhooks !== null && $verdict === 'malicious') {
            $this->webhooks->dispatchEvent($orgId, 'verdict.malicious', [
                'submission_uid' => $submissionUid,
                'case_id' => (int) $sub['case_id'],
                'subject' => $sub['subject'],
                'sender_domain' => $sub['sender_domain'],
                'classification' => $classificationCode,
                'severity' => $severity,
            ]);
        }
    }

    /** @return array<string, mixed> */
    private function requireAuthorizedSubmission(AuthContext $ctx, string $uid, string $perm, Request $request): array
    {
        $orgId = (int) $ctx->organizationId;
        $sub = $this->submissions->findByUidForOrg($uid, $orgId);
        if ($sub === null) {
            throw new NotFoundException('EnvelopeX submission not found.');
        }
        $this->caseService->getAuthorizedCase($ctx, (int) $sub['case_id'], $request);
        $this->rbac->requirePermission($ctx, $perm, $request, 'email_submission', $uid, (int) $sub['case_id']);
        return $sub;
    }
}
