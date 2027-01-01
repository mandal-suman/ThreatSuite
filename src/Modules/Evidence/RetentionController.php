<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Evidence;

use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class RetentionController
{
    public function __construct(
        private readonly RetentionService $retention,
        private readonly RbacService $rbac,
        private readonly View $view
    ) {
    }

    public function preview(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'organization.read', $request, 'retention_policy');
        $days = max(1, min(3650, (int) $request->query('days', 365)));
        $report = $this->retention->previewExpiry((int) $ctx->organizationId, $days, 100);

        return Response::html($this->view->render('admin/retention', [
            'pageTitle' => 'Evidence Retention Preview',
            'breadcrumbs' => [
                ['label' => 'Administration', 'url' => '/admin/organization'],
                ['label' => 'Retention Preview', 'url' => '/admin/retention'],
            ],
            'report' => $report,
        ]));
    }
}
