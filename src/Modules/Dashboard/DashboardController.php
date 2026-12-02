<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Dashboard;

use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Correlations\CorrelationRepository;
use ThreatSuite\Modules\IOCVault\IocRepository;
use ThreatSuite\Modules\Rbac\AuthContext;

final class DashboardController
{
    public function __construct(
        private readonly CaseRepository $cases,
        private readonly IocRepository $iocs,
        private readonly CorrelationRepository $correlations,
        private readonly AuditService $audit,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $orgId = (int) $ctx->organizationId;
        $stats = $this->cases->getDashboardStats($orgId, $ctx);
        $stats['tracked_iocs'] = $this->iocs->countActiveForOrg($orgId);
        $stats['correlation_matches'] = $this->correlations->countForOrg($orgId);
        $breakdowns = $this->cases->getBreakdownStats($orgId, $ctx);
        $recentCases = $this->cases->searchForOrg($orgId, $ctx, [], 8, 0)['items'];
        $recentCorrelations = $this->correlations->searchForOrg($orgId, [], 6, 0)['items'];

        $recentActivity = [];
        if ($ctx->hasPermission('audit.read')) {
            $recentActivity = $this->audit->searchForOrganization($orgId, [], 8, 0)['items'];
        } elseif ($ctx->hasPermission('audit.read_own')) {
            $recentActivity = $this->audit->listRecentForUser($orgId, $ctx->userId, 8);
        }

        return Response::html($this->view->render('dashboard/index', [
            'pageTitle' => 'Security Operations Overview',
            'breadcrumbs' => [['label' => 'SOC Dashboard', 'url' => '/dashboard']],
            'stats' => $stats,
            'breakdowns' => $breakdowns,
            'recentCases' => $recentCases,
            'recentCorrelations' => $recentCorrelations,
            'recentActivity' => $recentActivity,
        ]));
    }

    public function search(Request $request, AuthContext $ctx): Response
    {
        $orgId = (int) $ctx->organizationId;
        $q = trim((string) $request->query('q', ''));
        $cases = [];
        $iocs = [];
        $correlations = [];

        if ($q !== '') {
            if ($ctx->hasPermission('cases.read')) {
                $cases = $this->cases->searchForOrg($orgId, $ctx, ['q' => $q], 15, 0)['items'];
                $correlations = $this->correlations->searchForOrg($orgId, ['q' => $q], 15, 0)['items'];
            }
            if ($ctx->hasPermission('iocs.read')) {
                $iocs = $this->iocs->searchForOrg($orgId, ['q' => $q], 15, 0)['items'];
            }
        }

        return Response::html($this->view->render('dashboard/search', [
            'pageTitle' => 'Global Investigation Search',
            'breadcrumbs' => [['label' => 'Search', 'url' => '/search']],
            'q' => $q,
            'cases' => $cases,
            'iocs' => $iocs,
            'correlations' => $correlations,
        ]));
    }
}
