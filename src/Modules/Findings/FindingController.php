<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Findings;

use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class FindingController
{
    public function __construct(
        private readonly FindingService $findings,
        private readonly RbacService $rbac,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'finding');
        $filters = [
            'case_id' => $request->query('case_id'),
            'source_module' => $request->query('source_module'),
            'source_kind' => $request->query('source_kind'),
            'severity' => $request->query('severity'),
            'disposition' => $request->query('disposition'),
            'q' => $request->query('q'),
        ];

        $rows = $this->findings->search((int) $ctx->organizationId, $filters, 150);

        return Response::html($this->view->render('findings/index', [
            'pageTitle' => 'Unified Findings',
            'breadcrumbs' => [
                ['label' => 'Investigation', 'url' => '/cases'],
                ['label' => 'Findings', 'url' => '/findings'],
            ],
            'findings' => $rows,
            'filters' => $filters,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    /** @param array<string, string> $params */
    public function show(Request $request, AuthContext $ctx, array $params): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'finding', $params['uid'] ?? null);
        $finding = $this->findings->findByUid((int) $ctx->organizationId, (string) ($params['uid'] ?? ''));
        if ($finding === null) {
            throw new NotFoundException('Finding not found.');
        }

        $history = $this->findings->listDispositions((int) $ctx->organizationId, (int) $finding['id']);
        return Response::html($this->view->render('findings/show', [
            'pageTitle' => 'Finding — ' . $finding['title'],
            'breadcrumbs' => [
                ['label' => 'Findings', 'url' => '/findings'],
                ['label' => $finding['title'], 'url' => '/findings/' . $finding['finding_uid']],
            ],
            'finding' => $finding,
            'dispositions' => $history,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    /** @param array<string, string> $params */
    public function updateDisposition(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        try {
            $this->findings->updateDisposition(
                $ctx,
                $uid,
                (string) $request->post('disposition', ''),
                (string) $request->post('reason', ''),
                $request
            );
            $this->sessions->flash('success', 'Finding disposition recorded.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/findings/' . rawurlencode($uid));
    }
}
