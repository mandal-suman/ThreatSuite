<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Cases;

use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Auth\UserRepository;
use ThreatSuite\Modules\Correlations\CorrelationRepository;
use ThreatSuite\Modules\Evidence\EvidenceRepository;
use ThreatSuite\Modules\IOCVault\IocRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;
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
        private readonly View $view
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
        if (!in_array($activeTab, ['overview', 'evidence', 'iocs', 'correlations', 'reports', 'notes', 'timeline', 'access'], true)) {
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
            'caseIocs' => $caseIocs,
            'caseCorrelations' => $caseCorrelations,
            'caseReports' => $caseReports,
            'notes' => $notes,
            'events' => $events,
            'members' => $members,
            'analysts' => $analysts,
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
        try {
            $this->cases->changeStatus($ctx, $caseId, $status, $closureSummary, $request);
            $this->sessions->flash('success', "Case status updated to {$status}.");
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/cases/' . $caseId);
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
