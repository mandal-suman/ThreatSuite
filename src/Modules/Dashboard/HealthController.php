<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Dashboard;

use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class HealthController
{
    public function __construct(
        private readonly HealthService $health,
        private readonly RbacService $rbac,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'organization.read', $request, 'health');
        $report = $this->health->evaluate((int) $ctx->organizationId);

        if ($request->isAjax()) {
            return Response::json($report);
        }

        return Response::html($this->view->render('admin/health', [
            'pageTitle' => 'Operational Health',
            'breadcrumbs' => [
                ['label' => 'Administration', 'url' => '/admin/organization'],
                ['label' => 'Operational Health', 'url' => '/admin/health'],
            ],
            'report' => $report,
        ]));
    }
}
