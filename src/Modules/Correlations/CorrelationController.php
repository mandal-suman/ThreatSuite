<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Correlations;

use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class CorrelationController
{
    public function __construct(
        private readonly CorrelationService $service,
        private readonly CorrelationRepository $repo,
        private readonly CaseRepository $caseRepo,
        private readonly RbacService $rbac,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'correlation');
        $orgId = (int) $ctx->organizationId;

        $page = max(1, (int) $request->query('page', 1));
        $limit = 30;
        $offset = ($page - 1) * $limit;

        $filters = [
            'q' => trim((string) $request->query('q', '')),
            'source_module' => trim((string) $request->query('source_module', '')),
            'indicator_type' => trim((string) $request->query('indicator_type', '')),
            'disposition' => trim((string) $request->query('disposition', '')),
            'case_id' => trim((string) $request->query('case_id', '')),
        ];

        $result = $this->repo->searchForOrg($orgId, $filters, $limit, $offset);
        $cases = $this->caseRepo->searchForOrg($orgId, $ctx, [], 50, 0)['items'];

        return Response::html($this->view->render('correlations/index', [
            'pageTitle' => 'Cross-Module Correlations',
            'breadcrumbs' => [['label' => 'Correlations', 'url' => '/correlations']],
            'correlations' => $result['items'],
            'total' => $result['total'],
            'page' => $page,
            'limit' => $limit,
            'filters' => $filters,
            'cases' => $cases,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    /** @param array<string, string> $params */
    public function updateDisposition(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $disposition = (string) $request->post('disposition', '');
        $reason = (string) $request->post('reason', '');
        $redirect = (string) $request->post('redirect_to', '/correlations');
        if (!str_starts_with($redirect, '/')) {
            $redirect = '/correlations';
        }

        try {
            $this->service->updateDisposition($ctx, $uid, $disposition, $reason, $request);
            $this->sessions->flash('success', 'Correlation disposition updated.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect($redirect);
    }
}
