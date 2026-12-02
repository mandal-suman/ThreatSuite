<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\LogSleuth;

use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Correlations\CorrelationRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class LogSleuthController
{
    public function __construct(
        private readonly LogSleuthService $service,
        private readonly LogSleuthRepository $repo,
        private readonly CaseRepository $caseRepo,
        private readonly CaseService $caseService,
        private readonly CorrelationRepository $corrRepo,
        private readonly RbacService $rbac,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'logsleuth');
        $orgId = (int) $ctx->organizationId;
        $selectedCaseId = (int) $request->query('case_id', 0);

        return Response::html($this->view->render('logsleuth/index', [
            'pageTitle' => 'LogSleuth — Security Log Investigation',
            'breadcrumbs' => [['label' => 'LogSleuth', 'url' => '/logsleuth']],
            'analyses' => $this->repo->listForOrg($orgId, 25),
            'cases' => $this->caseRepo->searchForOrg($orgId, $ctx, [], 50, 0)['items'],
            'selectedCaseId' => $selectedCaseId,
            'timezones' => \DateTimeZone::listIdentifiers(),
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function analyze(Request $request, AuthContext $ctx): Response
    {
        $caseId = (int) $request->post('case_id', 0);
        if ($caseId <= 0) {
            $this->sessions->flash('error', 'Select an authorized target case before ingesting a log file.');
            return Response::redirect('/logsleuth');
        }

        try {
            $uid = $this->service->ingestAndAnalyze(
                $ctx,
                $caseId,
                $request->file('log_file'),
                (string) $request->post('format', 'auto'),
                (string) $request->post('assumed_timezone', $ctx->organizationTimezone),
                (int) $request->post('auth_fail_threshold', 5),
                (int) $request->post('auth_fail_window_seconds', 300),
                $request
            );
            $this->sessions->flash('success', 'Log file quarantined, parsed, and evaluated for behavioral patterns.');
            return Response::redirect('/logsleuth/' . $uid);
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
            return Response::redirect('/logsleuth?case_id=' . $caseId);
        }
    }

    /** @param array<string, string> $params */
    public function show(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $orgId = (int) $ctx->organizationId;
        $analysis = $this->repo->findByUidForOrg($uid, $orgId);
        if ($analysis === null) {
            throw new NotFoundException('LogSleuth analysis not found.');
        }

        $this->caseService->getAuthorizedCase($ctx, (int) $analysis['case_id'], $request);

        $page = max(1, (int) $request->query('page', 1));
        $limit = 50;
        $offset = ($page - 1) * $limit;

        $filters = [
            'source_ip' => trim((string) $request->query('source_ip', '')),
            'username' => trim((string) $request->query('username', '')),
            'http_method' => trim((string) $request->query('http_method', '')),
            'http_status' => trim((string) $request->query('http_status', '')),
            'outcome' => trim((string) $request->query('outcome', '')),
            'uri_path' => trim((string) $request->query('uri_path', '')),
            'q' => trim((string) $request->query('q', '')),
            'regex' => trim((string) $request->query('regex', '')),
        ];

        $regexError = null;
        try {
            $eventPage = $this->repo->searchEvents($orgId, (int) $analysis['id'], $filters, $limit, $offset);
            $regexError = $eventPage['regex_error'];
        } catch (ValidationException $e) {
            $regexError = $e->getMessage();
            $filters['regex'] = '';
            $eventPage = $this->repo->searchEvents($orgId, (int) $analysis['id'], $filters, $limit, $offset);
        }

        $correlations = $this->corrRepo->searchForOrg($orgId, [
            'case_id' => (int) $analysis['case_id'],
            'source_module' => 'logsleuth',
        ], 50, 0)['items'];

        return Response::html($this->view->render('logsleuth/show', [
            'pageTitle' => 'LogSleuth — ' . $analysis['original_filename'],
            'breadcrumbs' => [
                ['label' => 'LogSleuth', 'url' => '/logsleuth'],
                ['label' => (string) $analysis['case_key'], 'url' => '/cases/' . (int) $analysis['case_id']],
                ['label' => (string) $analysis['original_filename'], 'url' => '/logsleuth/' . $uid],
            ],
            'analysis' => $analysis,
            'summary' => json_decode((string) $analysis['summary_json'], true) ?: [],
            'detections' => json_decode((string) $analysis['detections_json'], true) ?: [],
            'extractedIndicators' => json_decode((string) $analysis['extracted_indicators_json'], true) ?: [],
            'sampleErrors' => json_decode((string) $analysis['sample_errors_json'], true) ?: [],
            'events' => $eventPage['items'],
            'totalEvents' => $eventPage['total'],
            'page' => $page,
            'limit' => $limit,
            'filters' => $filters,
            'regexError' => $regexError,
            'correlations' => $correlations,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    /** @param array<string, string> $params */
    public function promote(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $ips = $request->post('ips', []);
        if (!is_array($ips) || $ips === []) {
            $this->sessions->flash('error', 'Select at least one IP address to record into IOCVault.');
            return Response::redirect('/logsleuth/' . rawurlencode($uid));
        }

        $count = $this->service->promoteIpsToIocVault($ctx, $uid, array_map('strval', $ips), $request);
        $this->sessions->flash('success', "Recorded {$count} new IP sighting(s) into IOCVault and updated correlations.");
        return Response::redirect('/logsleuth/' . rawurlencode($uid));
    }
}
