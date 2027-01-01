<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Cases;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Auth\UserRepository;
use ThreatSuite\Modules\Correlations\CorrelationRepository;
use ThreatSuite\Modules\Evidence\EvidenceRepository;
use ThreatSuite\Modules\Findings\FindingService;
use ThreatSuite\Modules\IOCVault\IocRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;
use ThreatSuite\Modules\Relationships\RelationshipService;
use ThreatSuite\Modules\Reports\ReportRepository;

final class CaseController
{
    public function __construct(
        private readonly CaseService $cases,
        private readonly CaseRepository $repo,
        private readonly EvidenceRepository $evidenceRepo,
        private readonly IocRepository $iocRepo,
        private readonly CorrelationRepository $corrRepo,
        private readonly ReportRepository $reportRepo,
        private readonly UserRepository $users,
        private readonly RbacService $rbac,
        private readonly SessionManager $sessions,
        private readonly View $view,
        private readonly ?CaseTaskService $tasks = null,
        private readonly ?CaseLinkService $caseLinks = null,
        private readonly ?FindingService $findings = null,
        private readonly ?RelationshipService $relationships = null,
        private readonly ?Database $db = null
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'case');
        $orgId = (int) $ctx->organizationId;

        $page = max(1, (int) $request->query('page', 1));
        $limit = 20;
        $offset = ($page - 1) * $limit;

        $filters = [
            'q' => trim((string) $request->query('q', '')),
            'status' => trim((string) $request->query('status', '')),
            'severity' => trim((string) $request->query('severity', '')),
            'lead_analyst_id' => trim((string) $request->query('lead_analyst_id', '')),
        ];

        $result = $this->repo->searchForOrg($orgId, $ctx, $filters, $limit, $offset);
        $analysts = $this->users->listActiveAnalystsForOrg($orgId);

        return Response::html($this->view->render('cases/index', [
            'pageTitle' => 'Cases & Evidence',
            'breadcrumbs' => [['label' => 'Cases & Evidence', 'url' => '/cases']],
            'cases' => $result['items'],
            'total' => $result['total'],
            'page' => $page,
            'limit' => $limit,
            'filters' => $filters,
            'analysts' => $analysts,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function createForm(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.create', $request, 'case');
        $orgId = (int) $ctx->organizationId;

        return Response::html($this->view->render('cases/create', [
            'pageTitle' => 'Create Investigation Case',
            'breadcrumbs' => [
                ['label' => 'Cases & Evidence', 'url' => '/cases'],
                ['label' => 'New Case', 'url' => '/cases/new'],
            ],
            'analysts' => $this->users->listActiveAnalystsForOrg($orgId),
            'errors' => [],
            'old' => [],
            'error' => null,
        ]));
    }

    public function store(Request $request, AuthContext $ctx): Response
    {
        $orgId = (int) $ctx->organizationId;
        $input = [
            'title' => $request->post('title', ''),
            'summary' => $request->post('summary', ''),
            'category' => $request->post('category', 'general'),
            'severity' => $request->post('severity', 'medium'),
            'access_policy' => $request->post('access_policy', 'organization'),
            'lead_analyst_id' => $request->post('lead_analyst_id', ''),
        ];

        try {
            $caseId = $this->cases->createCase($ctx, $input, $request);
            $this->sessions->flash('success', 'Investigation case created.');
            return Response::redirect('/cases/' . $caseId);
        } catch (ValidationException $e) {
            return Response::html($this->view->render('cases/create', [
                'pageTitle' => 'Create Investigation Case',
                'breadcrumbs' => [
                    ['label' => 'Cases & Evidence', 'url' => '/cases'],
                    ['label' => 'New Case', 'url' => '/cases/new'],
                ],
                'analysts' => $this->users->listActiveAnalystsForOrg($orgId),
                'errors' => $e->errors(),
                'old' => $input,
                'error' => $e->getMessage(),
            ]), 422);
        }
    }

    /** @param array<string, string> $params */
    public function show(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        $case = $this->cases->getAuthorizedCase($ctx, $caseId, $request);
        $orgId = (int) $ctx->organizationId;

        $activeTab = (string) $request->query('tab', 'overview');
        $allowedTabs = ['overview', 'evidence', 'findings', 'iocs', 'correlations', 'relationships', 'tasks', 'links', 'reports', 'notes', 'timeline', 'access'];
        if (!in_array($activeTab, $allowedTabs, true)) {
            $activeTab = 'overview';
        }

        $artifacts = $ctx->hasPermission('artifacts.view')
            ? $this->evidenceRepo->listForCase($caseId, $orgId)
            : [];
        $caseIocs = $ctx->hasPermission('iocs.read')
            ? $this->iocRepo->listForCase($caseId, $orgId)
            : [];
        $caseCorrelations = $this->corrRepo->listForCase($caseId, $orgId);
        $caseReports = $ctx->hasPermission('reports.read')
            ? $this->reportRepo->listForCase($caseId, $orgId)
            : [];
        $caseFindings = $this->findings !== null ? $this->findings->search($orgId, ['case_id' => $caseId], 100) : [];
        $caseRelations = $this->relationships !== null ? $this->relationships->expandOneHop($orgId, null, null, $caseId, 100)['edges'] : [];
        $caseTasks = $this->tasks !== null ? $this->tasks->listForCase($orgId, $caseId) : [];
        $incompleteHighTasks = $this->tasks !== null ? $this->tasks->countIncompleteHighPriority($orgId, $caseId) : 0;
        $linkedCases = $this->caseLinks !== null ? $this->caseLinks->listForCase($orgId, $caseId) : [];
        $orgCases = $this->repo->searchForOrg($orgId, $ctx, [], 50, 0)['items'];

        $notes = $this->repo->listNotes($caseId, $orgId);
        $events = $this->repo->listEvents($caseId, $orgId, 100);
        $members = $this->repo->listMembers($caseId, $orgId);
        $analysts = $this->users->listActiveAnalystsForOrg($orgId);

        return Response::html($this->view->render('cases/show', [
            'pageTitle' => $case['case_key'] . ' — ' . $case['title'],
            'breadcrumbs' => [
                ['label' => 'Cases & Evidence', 'url' => '/cases'],
                ['label' => (string) $case['case_key'], 'url' => '/cases/' . $caseId],
            ],
            'currentCase' => $case,
            'activeTab' => $activeTab,
            'artifacts' => $artifacts,
            'caseFindings' => $caseFindings,
            'caseIocs' => $caseIocs,
            'caseCorrelations' => $caseCorrelations,
            'caseRelations' => $caseRelations,
            'caseTasks' => $caseTasks,
            'incompleteHighTasks' => $incompleteHighTasks,
            'linkedCases' => $linkedCases,
            'orgCases' => $orgCases,
            'caseReports' => $caseReports,
            'notes' => $notes,
            'events' => $events,
            'members' => $members,
            'analysts' => $analysts,
            'closureCodes' => CaseLinkService::CLOSURE_CODES,
            'taskTemplates' => array_keys(CaseTaskService::templates()),
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    /** @param array<string, string> $params */
    public function updateStatus(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        $status = (string) $request->post('status', '');
        $closureSummary = (string) $request->post('closure_summary', '');
        $closureCode = trim((string) $request->post('closure_code', ''));
        try {
            $this->cases->changeStatus($ctx, $caseId, $status, $closureSummary, $request);
            if ($this->db !== null && $status === 'closed' && array_key_exists($closureCode, CaseLinkService::CLOSURE_CODES)) {
                $this->db->execute(
                    'UPDATE cases SET closure_code = ? WHERE id = ? AND organization_id = ?',
                    [$closureCode, $caseId, (int) $ctx->organizationId]
                );
            }
            $warn = ($status === 'closed' && $this->tasks !== null)
                ? $this->tasks->countIncompleteHighPriority((int) $ctx->organizationId, $caseId)
                : 0;
            $msg = "Case status updated to {$status}.";
            if ($warn > 0) {
                $msg .= " Warning: {$warn} high/critical priority task(s) remain incomplete.";
            }
            $this->sessions->flash('success', $msg);
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/cases/' . $caseId);
    }

    /** @param array<string, string> $params */
    public function addTask(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        if ($this->tasks === null) {
            return Response::redirect('/cases/' . $caseId . '?tab=tasks');
        }
        $assigneeRaw = (string) $request->post('assignee_user_id', '');
        try {
            $this->tasks->create(
                $ctx,
                $caseId,
                (string) $request->post('title', ''),
                (string) $request->post('task_category', 'investigation'),
                (string) $request->post('priority', 'medium'),
                (string) $request->post('instructions', ''),
                $assigneeRaw !== '' ? (int) $assigneeRaw : null,
                (string) $request->post('due_at', ''),
                $request
            );
            $this->sessions->flash('success', 'Case task added.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/cases/' . $caseId . '?tab=tasks');
    }

    /** @param array<string, string> $params */
    public function applyTaskTemplate(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        if ($this->tasks === null) {
            return Response::redirect('/cases/' . $caseId . '?tab=tasks');
        }
        try {
            $count = $this->tasks->applyTemplate($ctx, $caseId, (string) $request->post('template_key', ''), $request);
            $this->sessions->flash('success', "Added {$count} guided checklist task(s).");
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/cases/' . $caseId . '?tab=tasks');
    }

    /** @param array<string, string> $params */
    public function updateTaskStatus(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        $taskUid = (string) ($params['task_uid'] ?? '');
        if ($this->tasks === null) {
            return Response::redirect('/cases/' . $caseId . '?tab=tasks');
        }
        try {
            $this->tasks->updateStatus($ctx, $caseId, $taskUid, (string) $request->post('status', ''), (string) $request->post('completion_note', ''), $request);
            $this->sessions->flash('success', 'Task status updated.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/cases/' . $caseId . '?tab=tasks');
    }

    /** @param array<string, string> $params */
    public function addCaseLink(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        $this->cases->getAuthorizedCase($ctx, $caseId, $request);
        $targetId = (int) $request->post('target_case_id', 0);
        $this->cases->getAuthorizedCase($ctx, $targetId, $request);
        if ($this->caseLinks === null) {
            return Response::redirect('/cases/' . $caseId . '?tab=links');
        }
        try {
            $this->caseLinks->link(
                (int) $ctx->organizationId,
                $caseId,
                $targetId,
                (string) $request->post('relation_type', 'analyst_linked'),
                (string) $request->post('explanation', ''),
                ((string) $request->post('analyst_confirmed', '0')) === '1',
                $ctx->userId
            );
            $this->sessions->flash('success', 'Related case link recorded.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/cases/' . $caseId . '?tab=links');
    }

    /** @param array<string, string> $params */
    public function updateSeverity(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        $severity = (string) $request->post('severity', '');
        $rationale = (string) $request->post('rationale', '');
        try {
            $this->cases->changeSeverity($ctx, $caseId, $severity, $rationale, $request);
            $this->sessions->flash('success', "Case severity updated to {$severity}.");
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/cases/' . $caseId);
    }

    /** @param array<string, string> $params */
    public function assignLead(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        $rawLead = (string) $request->post('lead_analyst_id', '');
        $leadId = $rawLead !== '' ? (int) $rawLead : null;
        try {
            $this->cases->assignLead($ctx, $caseId, $leadId, $request);
            $this->sessions->flash('success', 'Case lead analyst updated.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/cases/' . $caseId . '?tab=access');
    }

    /** @param array<string, string> $params */
    public function addMember(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        $userId = (int) $request->post('user_id', 0);
        $accessLevel = (string) $request->post('access_level', 'collaborator');
        try {
            $this->cases->addMember($ctx, $caseId, $userId, $accessLevel, $request);
            $this->sessions->flash('success', 'Case collaborator access updated.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/cases/' . $caseId . '?tab=access');
    }

    /** @param array<string, string> $params */
    public function addNote(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        $visibility = (string) $request->post('visibility', 'internal');
        $body = (string) $request->post('body', '');
        try {
            $this->cases->addNote($ctx, $caseId, $visibility, $body, $request);
            $this->sessions->flash('success', 'Investigation note added.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/cases/' . $caseId . '?tab=notes');
    }

    /** @param array<string, string> $params */
    public function editNote(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        $noteId = (int) ($params['note_id'] ?? 0);
        $body = (string) $request->post('body', '');
        try {
            $this->cases->editNote($ctx, $caseId, $noteId, $body, $request);
            $this->sessions->flash('success', 'Case note revised; prior version preserved.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/cases/' . $caseId . '?tab=notes');
    }

    public function timeline(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'case_timeline');
        $orgId = (int) $ctx->organizationId;

        $page = max(1, (int) $request->query('page', 1));
        $limit = 30;
        $offset = ($page - 1) * $limit;

        $filters = [
            'event_type' => trim((string) $request->query('event_type', '')),
            'q' => trim((string) $request->query('q', '')),
        ];

        $result = $this->repo->listRecentOrgTimeline($orgId, $ctx, $filters, $limit, $offset);
        $eventTypes = $this->repo->listTimelineEventTypes($orgId);

        return Response::html($this->view->render('cases/timeline', [
            'pageTitle' => 'Investigation Timeline',
            'breadcrumbs' => [
                ['label' => 'Investigations', 'url' => '/cases'],
                ['label' => 'Timeline', 'url' => '/timeline'],
            ],
            'events' => $result['items'],
            'total' => $result['total'],
            'page' => $page,
            'limit' => $limit,
            'filters' => $filters,
            'eventTypes' => $eventTypes,
        ]));
    }
}
