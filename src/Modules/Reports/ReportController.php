<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Reports;

use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class ReportController
{
    public function __construct(
        private readonly ReportService $service,
        private readonly ReportRepository $repo,
        private readonly CaseRepository $caseRepo,
        private readonly RbacService $rbac,
        private readonly AuditService $audit,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'reports.read', $request, 'report_snapshot');
        $orgId = (int) $ctx->organizationId;

        return Response::html($this->view->render('reports/index', [
            'pageTitle' => 'Case Reports',
            'breadcrumbs' => [['label' => 'Case Reports', 'url' => '/reports']],
            'reports' => $this->repo->listForOrg($orgId, 40),
            'cases' => $this->caseRepo->searchForOrg($orgId, $ctx, [], 50, 0)['items'],
            'selectedCaseId' => (int) $request->query('case_id', 0),
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function generate(Request $request, AuthContext $ctx): Response
    {
        $caseId = (int) $request->post('case_id', 0);
        if ($caseId <= 0) {
            $this->sessions->flash('error', 'Select a case to snapshot.');
            return Response::redirect('/reports');
        }

        $redaction = [
            'redact_emails' => ((string) $request->post('redact_emails', '0')) === '1',
            'redact_ips' => ((string) $request->post('redact_ips', '0')) === '1',
            'redact_url_queries' => ((string) $request->post('redact_url_queries', '0')) === '1',
            'exclude_internal_notes' => ((string) $request->post('exclude_internal_notes', '0')) === '1',
        ];
        $conclusion = (string) $request->post('analyst_conclusion', '');

        try {
            $uid = $this->service->generateSnapshot($ctx, $caseId, $redaction, $conclusion, $request);
            $this->sessions->flash('success', 'Immutable case report snapshot generated.');
            return Response::redirect('/reports/' . $uid);
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
            return Response::redirect('/reports?case_id=' . $caseId);
        }
    }

    /** @param array<string, string> $params */
    public function show(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $report = $this->service->getAuthorizedSnapshot($ctx, $uid, 'reports.read', $request);
        $snapshot = json_decode((string) $report['snapshot_json'], true) ?: [];

        $this->audit->record(
            (int) $ctx->organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'reporting',
            'report.view',
            'success',
            $request,
            'report_snapshot',
            $uid,
            (int) $report['case_id'],
            null,
            ['version' => (int) $report['version_number']],
            null,
            $ctx->sessionRef
        );

        $caseModifiedAfter = strtotime((string) $report['case_current_updated_at']) > strtotime((string) $report['case_updated_at_snapshot']);

        return Response::html($this->view->render('reports/show', [
            'pageTitle' => (string) $report['title'],
            'breadcrumbs' => [
                ['label' => 'Case Reports', 'url' => '/reports'],
                ['label' => (string) $report['case_key'], 'url' => '/cases/' . (int) $report['case_id']],
                ['label' => 'v' . (int) $report['version_number'], 'url' => '/reports/' . $uid],
            ],
            'report' => $report,
            'snapshot' => $snapshot,
            'approvals' => $this->repo->listApprovals((int) $ctx->organizationId, (int) $report['id']),
            'attributions' => ReportService::sourceAttributions(),
            'caseModifiedAfter' => $caseModifiedAfter,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    /** @param array<string, string> $params */
    public function approve(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        try {
            $this->service->recordApprovalDecision(
                $ctx,
                $uid,
                (string) $request->post('decision', ''),
                (string) $request->post('comment', ''),
                $request
            );
            $this->sessions->flash('success', 'Report approval decision recorded.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/reports/' . rawurlencode($uid));
    }

    /** @param array<string, string> $params */
    public function export(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $format = strtolower((string) $request->query('format', 'html'));

        if ($format === 'json') {
            $jsonBytes = $this->service->buildCaseBundleJson($ctx, $uid, $request);
            return Response::textDownload($jsonBytes, "threatsuite-case-bundle-{$uid}.json", 'application/json; charset=UTF-8');
        }
        if ($format === 'pdf') {
            $pdfBytes = $this->service->buildPdfExport($ctx, $uid, $request);
            return Response::textDownload($pdfBytes, "threatsuite-report-{$uid}.pdf", 'application/pdf');
        }

        $report = $this->service->getAuthorizedSnapshot($ctx, $uid, 'reports.export', $request);
        $this->service->auditExport($ctx, $report, 'html', $request);
        return Response::textDownload((string) $report['rendered_html'], "threatsuite-report-{$uid}.html", 'text/html; charset=UTF-8');
    }
}
