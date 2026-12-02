<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\URLScope;

use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Providers\ProviderRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class UrlScopeController
{
    public function __construct(
        private readonly UrlScopeService $service,
        private readonly UrlScopeRepository $repo,
        private readonly CaseRepository $caseRepo,
        private readonly CaseService $caseService,
        private readonly ProviderRepository $providers,
        private readonly RbacService $rbac,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'urlscope');
        $orgId = (int) $ctx->organizationId;

        return Response::html($this->view->render('urlscope/index', [
            'pageTitle' => 'URLScope — Suspicious URL Investigation',
            'breadcrumbs' => [['label' => 'URLScope', 'url' => '/urlscope']],
            'analyses' => $this->repo->listForOrg($orgId, 25),
            'cases' => $this->caseRepo->searchForOrg($orgId, $ctx, [], 50, 0)['items'],
            'selectedCaseId' => (int) $request->query('case_id', 0),
            'prefillUrl' => (string) $request->query('url', ''),
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function analyze(Request $request, AuthContext $ctx): Response
    {
        $caseId = (int) $request->post('case_id', 0);
        $rawUrl = (string) $request->post('url', '');
        $inspectRedirects = ((string) $request->post('inspect_redirects', '0')) === '1';

        if ($caseId <= 0) {
            $this->sessions->flash('error', 'Select a target case before analyzing a URL.');
            return Response::redirect('/urlscope');
        }

        try {
            $uid = $this->service->analyze($ctx, $caseId, $rawUrl, $inspectRedirects, $request);
            $this->sessions->flash('success', 'URL parsed safely' . ($inspectRedirects ? ' with SSRF-guarded header inspection.' : ' (passive lexical analysis only).'));
            return Response::redirect('/urlscope/' . $uid);
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
            return Response::redirect('/urlscope?case_id=' . $caseId);
        }
    }

    /** @param array<string, string> $params */
    public function show(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $orgId = (int) $ctx->organizationId;
        $row = $this->repo->findByUidForOrg($uid, $orgId);
        if ($row === null) {
            throw new NotFoundException('URLScope analysis not found.');
        }

        $this->caseService->getAuthorizedCase($ctx, (int) $row['case_id'], $request);
        $enrichments = $this->providers->listForIndicator($orgId, 'url', (string) $row['normalized_url'], 10);
        $enabledProviders = array_values(array_filter(
            $this->providers->listForOrg($orgId),
            static fn (array $p): bool => ((int) $p['enabled']) === 1 && $p['provider_key'] === 'phishtank'
        ));

        return Response::html($this->view->render('urlscope/show', [
            'pageTitle' => 'URLScope — ' . $row['host'],
            'breadcrumbs' => [
                ['label' => 'URLScope', 'url' => '/urlscope'],
                ['label' => (string) $row['case_key'], 'url' => '/cases/' . (int) $row['case_id']],
                ['label' => (string) $row['host'], 'url' => '/urlscope/' . $uid],
            ],
            'analysis' => $row,
            'parsedParts' => json_decode((string) $row['parsed_parts_json'], true) ?: [],
            'signals' => json_decode((string) $row['lexical_signals_json'], true) ?: [],
            'hops' => json_decode((string) $row['redirect_hops_json'], true) ?: [],
            'tls' => !empty($row['tls_metadata_json']) ? json_decode((string) $row['tls_metadata_json'], true) : null,
            'enrichments' => $enrichments,
            'urlProviders' => $enabledProviders,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    /** @param array<string, string> $params */
    public function promote(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $count = $this->service->promoteToIocVault($ctx, $uid, $request);
        $this->sessions->flash('success', "Recorded {$count} sighting(s) into IOCVault.");
        return Response::redirect('/urlscope/' . rawurlencode($uid));
    }
}
