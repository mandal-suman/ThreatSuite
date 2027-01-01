<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Relationships;

use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class RelationshipController
{
    public function __construct(
        private readonly RelationshipService $relationships,
        private readonly RbacService $rbac,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'relationship');
        $entityType = $request->query('entity_type');
        $entityId = $request->query('entity_id');
        $caseIdRaw = (string) ($request->query('case_id') ?? '');
        $caseId = $caseIdRaw !== '' ? (int) $caseIdRaw : null;

        $graph = $this->relationships->expandOneHop(
            (int) $ctx->organizationId,
            is_string($entityType) ? $entityType : null,
            is_string($entityId) ? $entityId : null,
            $caseId,
            100
        );

        return Response::html($this->view->render('relationships/index', [
            'pageTitle' => 'Relationship Explorer',
            'breadcrumbs' => [
                ['label' => 'Investigation', 'url' => '/cases'],
                ['label' => 'Relationships', 'url' => '/relationships'],
            ],
            'edges' => $graph['edges'],
            'nodes' => $graph['nodes'],
            'filters' => ['entity_type' => $entityType, 'entity_id' => $entityId, 'case_id' => $caseIdRaw],
        ]));
    }
}
