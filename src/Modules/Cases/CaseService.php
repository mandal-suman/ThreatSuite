<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Cases;

use ThreatSuite\Core\Exceptions\AuthorizationException;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Auth\UserRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

class CaseService
{
    public const SEVERITIES = ['informational', 'low', 'medium', 'high', 'critical'];
    public const STATUSES = ['open', 'investigating', 'pending', 'closed'];
    public const ACCESS_POLICIES = ['organization', 'restricted'];

    public function __construct(
        private readonly CaseRepository $repo,
        private readonly UserRepository $users,
        private readonly RbacService $rbac,
        private readonly AuditService $audit
    ) {
    }

    /** @return array<string, mixed> */
    public function getAuthorizedCase(AuthContext $ctx, int $caseId, Request $request): array
    {
        if ($ctx->organizationId === null) {
            throw new AuthorizationException('No active organization selected.');
        }

        $case = $this->repo->findByIdForOrg($caseId, $ctx->organizationId);
        if ($case === null) {
            throw new NotFoundException('Case not found in the active organization.');
        }

        $member = $this->repo->findMember($caseId, $ctx->organizationId, $ctx->userId);
        if (!$this->rbac->canAccessCase($ctx, $case, $member)) {
            $this->audit->record(
                $ctx->organizationId,
                $ctx->userId,
                'user',
                $ctx->roleSnapshot(),
                'authorization',
                'case.access_denied',
                'denied',
                $request,
                'case',
                (string) $caseId,
                $caseId,
                null,
                null,
                'CASE_ACCESS_RESTRICTED',
                $ctx->sessionRef
            );
            throw new AuthorizationException('You do not have access to this case.');
        }

        return $case;
    }

    /** @param array<string, mixed> $input */
    public function createCase(AuthContext $ctx, array $input, Request $request): int
    {
        $this->rbac->requirePermission($ctx, 'cases.create', $request, 'case');
        $orgId = (int) $ctx->organizationId;

        $title = trim((string) ($input['title'] ?? ''));
        $summary = trim((string) ($input['summary'] ?? ''));
        $category = trim((string) ($input['category'] ?? 'general'));
        $severity = strtolower(trim((string) ($input['severity'] ?? 'medium')));
        $accessPolicy = strtolower(trim((string) ($input['access_policy'] ?? 'organization')));
        $leadIdRaw = $input['lead_analyst_id'] ?? null;
        $leadId = ($leadIdRaw !== null && $leadIdRaw !== '') ? (int) $leadIdRaw : $ctx->userId;

        $errors = [];
        if (mb_strlen($title) < 3 || mb_strlen($title) > 200) {
            $errors['title'] = 'Case title must be 3–200 characters.';
        }
        if (mb_strlen($summary) < 5) {
            $errors['summary'] = 'Case summary must be at least 5 characters.';
        }
        if (!in_array($severity, self::SEVERITIES, true)) {
            $errors['severity'] = 'Invalid severity level.';
        }
        if (!in_array($accessPolicy, self::ACCESS_POLICIES, true)) {
            $errors['access_policy'] = 'Invalid access policy.';
        }
        if ($leadId !== null) {
            $membership = $this->users->findMembership($orgId, $leadId);
            if ($membership === null || $membership['membership_status'] !== 'active') {
                $errors['lead_analyst_id'] = 'Lead analyst must be an active member of this organization.';
            }
        }
        if ($errors !== []) {
            throw new ValidationException('Please correct the case fields.', $errors);
        }

        $caseId = $this->repo->create([
            'organization_id' => $orgId,
            'title' => $title,
            'summary' => $summary,
            'category' => $category !== '' ? mb_substr($category, 0, 64) : 'general',
            'severity' => $severity,
            'status' => 'open',
            'access_policy' => $accessPolicy,
            'lead_analyst_id' => $leadId,
            'created_by' => $ctx->userId,
        ]);

        $created = $this->repo->findByIdForOrg($caseId, $orgId);
        $caseKey = (string) ($created['case_key'] ?? $caseId);

        $this->repo->recordEvent($caseId, $orgId, $ctx->userId, 'case.created', "Case {$caseKey} created ({$severity})", [
            'severity' => $severity,
            'access_policy' => $accessPolicy,
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'case_management',
            'case.create',
            'success',
            $request,
            'case',
            $caseKey,
            $caseId,
            null,
            ['title' => $title, 'severity' => $severity, 'access_policy' => $accessPolicy],
            null,
            $ctx->sessionRef
        );

        return $caseId;
    }

    public function changeStatus(AuthContext $ctx, int $caseId, string $newStatus, string $closureSummary, Request $request): void
    {
        $case = $this->getAuthorizedCase($ctx, $caseId, $request);
        $orgId = (int) $ctx->organizationId;
        $oldStatus = (string) $case['status'];

        if (!in_array($newStatus, self::STATUSES, true)) {
            throw new ValidationException('Invalid case status.', ['status' => 'Select a valid lifecycle status.']);
        }
        if ($oldStatus === $newStatus) {
            return;
        }

        if ($oldStatus === 'closed') {
            $this->rbac->requirePermission($ctx, 'cases.reopen', $request, 'case', (string) $case['case_key'], $caseId);
        } elseif ($newStatus === 'closed') {
            $this->rbac->requirePermission($ctx, 'cases.close', $request, 'case', (string) $case['case_key'], $caseId);
            if (mb_strlen(trim($closureSummary)) < 10) {
                throw new ValidationException(
                    'Closing a case requires a closure summary (at least 10 characters).',
                    ['closure_summary' => 'Provide an investigation closure summary before closing.']
                );
            }
        } else {
            $this->rbac->requirePermission($ctx, 'cases.update', $request, 'case', (string) $case['case_key'], $caseId);
        }

        $this->repo->updateStatus(
            $caseId,
            $orgId,
            $newStatus,
            $newStatus === 'closed' ? trim($closureSummary) : null,
            $newStatus === 'closed' ? $ctx->userId : null
        );

        $action = $oldStatus === 'closed' ? 'case.reopen' : ($newStatus === 'closed' ? 'case.close' : 'case.status_change');
        $this->repo->recordEvent($caseId, $orgId, $ctx->userId, $action, "Status changed from {$oldStatus} to {$newStatus}", [
            'from' => $oldStatus,
            'to' => $newStatus,
            'closure_summary' => $newStatus === 'closed' ? trim($closureSummary) : null,
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'case_management',
            $action,
            'success',
            $request,
            'case',
            (string) $case['case_key'],
            $caseId,
            null,
            ['before' => $oldStatus, 'after' => $newStatus],
            null,
            $ctx->sessionRef
        );
    }

    public function changeSeverity(AuthContext $ctx, int $caseId, string $newSeverity, string $rationale, Request $request): void
    {
        $case = $this->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'cases.update', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;

        if (!in_array($newSeverity, self::SEVERITIES, true)) {
            throw new ValidationException('Invalid severity level.', ['severity' => 'Select a valid severity level.']);
        }
        $oldSeverity = (string) $case['severity'];
        if ($oldSeverity === $newSeverity) {
            return;
        }

        $this->repo->updateSeverity($caseId, $orgId, $newSeverity);
        $cleanRationale = trim($rationale);
        $this->repo->recordEvent($caseId, $orgId, $ctx->userId, 'case.severity_change', "Severity changed from {$oldSeverity} to {$newSeverity}", [
            'from' => $oldSeverity,
            'to' => $newSeverity,
            'rationale' => $cleanRationale,
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'case_management',
            'case.severity_change',
            'success',
            $request,
            'case',
            (string) $case['case_key'],
            $caseId,
            null,
            ['before' => $oldSeverity, 'after' => $newSeverity, 'rationale' => $cleanRationale],
            null,
            $ctx->sessionRef
        );
    }

    public function assignLead(AuthContext $ctx, int $caseId, ?int $leadAnalystId, Request $request): void
    {
        $case = $this->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'cases.assign', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;

        if ($leadAnalystId !== null) {
            $membership = $this->users->findMembership($orgId, $leadAnalystId);
            if ($membership === null || $membership['membership_status'] !== 'active') {
                throw new ValidationException('Selected lead analyst is not an active member of this organization.');
            }
        }

        $oldLead = $case['lead_analyst_id'] !== null ? (int) $case['lead_analyst_id'] : null;
        $this->repo->assignLead($caseId, $orgId, $leadAnalystId, $ctx->userId);

        $this->repo->recordEvent($caseId, $orgId, $ctx->userId, 'case.assign', 'Case lead analyst updated', [
            'previous_lead_id' => $oldLead,
            'new_lead_id' => $leadAnalystId,
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'case_management',
            'case.assign',
            'success',
            $request,
            'case',
            (string) $case['case_key'],
            $caseId,
            null,
            ['before' => $oldLead, 'after' => $leadAnalystId],
            null,
            $ctx->sessionRef
        );
    }

    public function addMember(AuthContext $ctx, int $caseId, int $targetUserId, string $accessLevel, Request $request): void
    {
        $case = $this->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'cases.manage_access', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;

        if (!in_array($accessLevel, ['collaborator', 'viewer'], true)) {
            throw new ValidationException('Invalid case member access level.');
        }
        $membership = $this->users->findMembership($orgId, $targetUserId);
        if ($membership === null || $membership['membership_status'] !== 'active') {
            throw new ValidationException('Target user must be an active member of this organization.');
        }

        $this->repo->upsertMember($caseId, $orgId, $targetUserId, $accessLevel, $ctx->userId);
        $this->repo->recordEvent($caseId, $orgId, $ctx->userId, 'case.member_added', "Added case {$accessLevel}", [
            'user_id' => $targetUserId,
            'access_level' => $accessLevel,
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'case_management',
            'case.member_update',
            'success',
            $request,
            'case',
            (string) $case['case_key'],
            $caseId,
            null,
            ['target_user_id' => $targetUserId, 'access_level' => $accessLevel],
            null,
            $ctx->sessionRef
        );
    }

    public function addNote(AuthContext $ctx, int $caseId, string $visibility, string $body, Request $request): int
    {
        $case = $this->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'cases.update', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;

        $cleanBody = trim($body);
        if ($cleanBody === '') {
            throw new ValidationException('Note body cannot be empty.', ['body' => 'Enter an investigation note.']);
        }
        if (!in_array($visibility, ['internal', 'report_visible'], true)) {
            $visibility = 'internal';
        }

        $noteId = $this->repo->addNote($caseId, $orgId, $ctx->userId, $visibility, $cleanBody);
        $this->repo->recordEvent($caseId, $orgId, $ctx->userId, 'case.note_added', "Analyst note added ({$visibility})", [
            'note_id' => $noteId,
            'visibility' => $visibility,
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'case_management',
            'case.note_add',
            'success',
            $request,
            'case_note',
            (string) $noteId,
            $caseId,
            null,
            ['visibility' => $visibility],
            null,
            $ctx->sessionRef
        );

        return $noteId;
    }

    public function editNote(AuthContext $ctx, int $caseId, int $noteId, string $newBody, Request $request): void
    {
        $case = $this->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'cases.update', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;

        $note = $this->repo->findNoteForCase($noteId, $caseId, $orgId);
        if ($note === null) {
            throw new NotFoundException('Case note not found.');
        }

        $cleanBody = trim($newBody);
        if ($cleanBody === '') {
            throw new ValidationException('Note body cannot be empty.');
        }

        $nextVersion = $this->repo->editNote($noteId, $orgId, $cleanBody, $ctx->userId);
        $this->repo->recordEvent($caseId, $orgId, $ctx->userId, 'case.note_edited', "Case note #{$noteId} revised to v{$nextVersion}", [
            'note_id' => $noteId,
            'version' => $nextVersion,
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'case_management',
            'case.note_edit',
            'success',
            $request,
            'case_note',
            (string) $noteId,
            $caseId,
            null,
            ['new_version' => $nextVersion],
            null,
            $ctx->sessionRef
        );
    }
}
