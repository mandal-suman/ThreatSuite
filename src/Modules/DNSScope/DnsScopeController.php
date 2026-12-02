<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\DNSScope;

use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class DnsScopeController
{
    public function __construct(
        private readonly DnsScopeService $service,
        private readonly DnsScopeRepository $repo,
        private readonly CaseRepository $caseRepo,
        private readonly CaseService $caseService,
        private readonly RbacService $rbac,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'dnsscope');
        $orgId = (int) $ctx->organizationId;

        return Response::html($this->view->render('dnsscope/index', [
            'pageTitle' => 'DNSScope — DNS Threat Investigation',
            'breadcrumbs' => [['label' => 'DNSScope', 'url' => '/dnsscope']],
            'analyses' => $this->repo->listForOrg($orgId, 25),
            'cases' => $this->caseRepo->searchForOrg($orgId, $ctx, [], 50, 0)['items'],
            'selectedCaseId' => (int) $request->query('case_id', 0),
            'prefillTarget' => (string) $request->query('target', ''),
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function query(Request $request, AuthContext $ctx): Response
    {
        $caseId = (int) $request->post('case_id', 0);
        $target = (string) $request->post('target', '');
        $resolver = (string) $request->post('resolver', 'system');
        $dkimSelector = (string) $request->post('dkim_selector', '');

        if ($caseId <= 0) {
            $this->sessions->flash('error', 'Select a target case before running a DNS query.');
            return Response::redirect('/dnsscope');
        }

        try {
            $uid = $this->service->query($ctx, $caseId, $target, $resolver, $dkimSelector, $request);
            $this->sessions->flash('success', "DNS query completed via {$resolver}.");
            return Response::redirect('/dnsscope/' . $uid);
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
            return Response::redirect('/dnsscope?case_id=' . $caseId);
        }
    }

    /** @param array<string, string> $params */
    public function show(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $orgId = (int) $ctx->organizationId;
        $row = $this->repo->findByUidForOrg($uid, $orgId);
        if ($row === null) {
            throw new NotFoundException('DNSScope analysis not found.');
        }

        $this->caseService->getAuthorizedCase($ctx, (int) $row['case_id'], $request);

        return Response::html($this->view->render('dnsscope/show', [
            'pageTitle' => 'DNSScope — ' . $row['query_target'],
            'breadcrumbs' => [
                ['label' => 'DNSScope', 'url' => '/dnsscope'],
                ['label' => (string) $row['case_key'], 'url' => '/cases/' . (int) $row['case_id']],
                ['label' => (string) $row['query_target'], 'url' => '/dnsscope/' . $uid],
            ],
            'analysis' => $row,
            'records' => json_decode((string) $row['records_json'], true) ?: [],
            'spf' => json_decode((string) $row['spf_analysis_json'], true) ?: [],
            'dmarc' => json_decode((string) $row['dmarc_analysis_json'], true) ?: [],
            'dkim' => !empty($row['dkim_analysis_json']) ? json_decode((string) $row['dkim_analysis_json'], true) : null,
            'heuristics' => json_decode((string) $row['heuristics_json'], true) ?: [],
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    /** @param array<string, string> $params */
    public function promote(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $count = $this->service->promoteToIocVault($ctx, $uid, $request);
        $this->sessions->flash('success', "Recorded {$count} DNS indicator sighting(s) into IOCVault.");
        return Response::redirect('/dnsscope/' . rawurlencode($uid));
    }
}
