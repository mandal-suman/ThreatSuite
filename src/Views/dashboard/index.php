<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, int> $stats */
/** @var array{by_severity: array<string, int>, by_status: array<string, int>} $breakdowns */
/** @var list<array<string, mixed>> $recentCases */
/** @var list<array<string, mixed>> $recentCorrelations */
/** @var list<array<string, mixed>> $recentActivity */

$breakdowns = $breakdowns ?? [
    'by_severity' => ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'informational' => 0],
    'by_status' => ['open' => 0, 'investigating' => 0, 'pending' => 0, 'closed' => 0],
];

$actionsHtml = $auth->hasPermission('cases.create')
    ? '<a href="/cases/new" class="btn btn-primary btn-sm"><i data-lucide="plus" width="15" height="15" aria-hidden="true"></i><span>New Case</span></a>'
    : '';

$sevBars = [
    ['label' => 'Critical', 'count' => (int) ($breakdowns['by_severity']['critical'] ?? 0), 'colorClass' => 'ts-chart-c10'],
    ['label' => 'High', 'count' => (int) ($breakdowns['by_severity']['high'] ?? 0), 'colorClass' => 'ts-chart-c3'],
    ['label' => 'Medium', 'count' => (int) ($breakdowns['by_severity']['medium'] ?? 0), 'colorClass' => 'ts-chart-c8'],
    ['label' => 'Low', 'count' => (int) ($breakdowns['by_severity']['low'] ?? 0), 'colorClass' => 'ts-chart-c2'],
    ['label' => 'Informational', 'count' => (int) ($breakdowns['by_severity']['informational'] ?? 0), 'colorClass' => 'ts-chart-c1'],
];
$statusBars = [
    ['label' => 'Open', 'count' => (int) ($breakdowns['by_status']['open'] ?? 0), 'colorClass' => 'ts-chart-c2'],
    ['label' => 'Investigating', 'count' => (int) ($breakdowns['by_status']['investigating'] ?? 0), 'colorClass' => 'ts-chart-c6'],
    ['label' => 'Pending Review', 'count' => (int) ($breakdowns['by_status']['pending'] ?? 0), 'colorClass' => 'ts-chart-c4'],
    ['label' => 'Closed', 'count' => (int) ($breakdowns['by_status']['closed'] ?? 0), 'colorClass' => 'ts-chart-c1'],
];
$totalCasesForChart = max(1, (int) ($stats['total_cases'] ?? 0));
?>
<?= $view->component('page_header', [
    'title' => 'Security Operations Overview',
    'subtitle' => 'Organization-scoped operational summary for ' . $auth->organizationName . ' (' . $auth->organizationTimezone . ').',
    'actionsHtml' => $actionsHtml,
]) ?>

<div class="row g-3 mb-4">
    <div class="col-sm-6 col-xl-3">
        <?= $view->component('kpi_tile', [
            'label' => 'Active Cases',
            'value' => $stats['active_cases'] ?? 0,
            'scope' => 'Permitted non-closed cases',
            'href' => '/cases?status=open',
            'icon' => 'folder-open',
        ]) ?>
    </div>
    <div class="col-sm-6 col-xl-3">
        <?= $view->component('kpi_tile', [
            'label' => 'High / Critical Open',
            'value' => $stats['high_critical_open'] ?? 0,
            'scope' => 'Priority triage queue',
            'href' => '/cases?severity=high',
            'icon' => 'shield-alert',
        ]) ?>
    </div>
    <div class="col-sm-6 col-xl-3">
        <?= $view->component('kpi_tile', [
            'label' => 'Tracked IOCs',
            'value' => $stats['tracked_iocs'] ?? 0,
            'scope' => 'Active canonical indicators',
            'href' => '/iocs',
            'icon' => 'database',
        ]) ?>
    </div>
    <div class="col-sm-6 col-xl-3">
        <?= $view->component('kpi_tile', [
            'label' => 'Cross-Module Matches',
            'value' => $stats['correlation_matches'] ?? 0,
            'scope' => 'IOCVault & prior case links',
            'href' => '/correlations',
            'icon' => 'git-merge',
        ]) ?>
    </div>
</div>

<div class="row g-3 mb-4">
    <div class="col-lg-6">
        <div class="ts-card h-100">
            <div class="ts-card-header">
                <h2 class="ts-card-title">
                    <i data-lucide="bar-chart-3" width="15" height="15" aria-hidden="true"></i>
                    <span>Case Severity Distribution</span>
                </h2>
                <span class="ts-subtle small ts-num"><?= (int) ($stats['total_cases'] ?? 0) ?> total cases</span>
            </div>
            <?= $view->component('chart_bars', ['bars' => $sevBars, 'totalCount' => $totalCasesForChart]) ?>
        </div>
    </div>
    <div class="col-lg-6">
        <div class="ts-card h-100">
            <div class="ts-card-header">
                <h2 class="ts-card-title">
                    <i data-lucide="pie-chart" width="15" height="15" aria-hidden="true"></i>
                    <span>Investigation Lifecycle Status</span>
                </h2>
                <a href="/timeline" class="small">View timeline</a>
            </div>
            <?= $view->component('chart_bars', ['bars' => $statusBars, 'totalCount' => $totalCasesForChart]) ?>
        </div>
    </div>
</div>

<?php if (!empty($recentCorrelations)): ?>
<div class="ts-card mb-4">
    <div class="ts-card-header">
        <h2 class="ts-card-title">
            <i data-lucide="git-merge" width="15" height="15" aria-hidden="true"></i>
            <span>Recent Cross-Module Correlations</span>
        </h2>
        <a href="/correlations" class="small">View all correlations</a>
    </div>
    <div class="ts-table-wrap">
        <table class="ts-table">
            <thead>
                <tr>
                    <th>Indicator</th>
                    <th>Case</th>
                    <th>Source Module</th>
                    <th>Match Context</th>
                    <th>Disposition</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($recentCorrelations as $co): ?>
                <tr>
                    <td class="ts-mono small"><?= $view->e($co['normalized_value']) ?></td>
                    <td><a href="/cases/<?= (int) $co['case_id'] ?>?tab=correlations" class="ts-mono small"><?= $view->e($co['case_key']) ?></a></td>
                    <td class="small"><?= $view->e($co['source_module']) ?></td>
                    <td class="small ts-muted"><?= $view->e($co['context_summary']) ?></td>
                    <td><?= $view->component('badge', ['type' => 'disposition', 'value' => (string) $co['disposition']]) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<?php endif; ?>

<div class="row g-3">
    <div class="col-lg-7">
        <div class="ts-card">
            <div class="ts-card-header">
                <h2 class="ts-card-title">Active Investigation Cases</h2>
                <a href="/cases" class="small">View all cases</a>
            </div>
            <?php if ($recentCases === []): ?>
                <?= $view->component('empty_state', [
                    'title' => 'No cases in this organization yet',
                    'message' => 'Create an investigation case to start quarantining evidence and recording findings.',
                    'ctaLabel' => $auth->hasPermission('cases.create') ? 'Create Case' : null,
                    'ctaHref' => $auth->hasPermission('cases.create') ? '/cases/new' : null,
                ]) ?>
            <?php else: ?>
                <div class="ts-table-wrap">
                    <table class="ts-table">
                        <thead>
                            <tr>
                                <th>Case</th>
                                <th>Severity</th>
                                <th>Status</th>
                                <th>Lead</th>
                                <th class="text-end">Evidence</th>
                            </tr>
                        </thead>
                        <tbody>
                        <?php foreach ($recentCases as $c): ?>
                            <tr>
                                <td>
                                    <a href="/cases/<?= (int) $c['id'] ?>" class="fw-semibold ts-mono"><?= $view->e($c['case_key']) ?></a>
                                    <div class="small ts-muted text-truncate ts-truncate-260"><?= $view->e($c['title']) ?></div>
                                </td>
                                <td><?= $view->component('badge', ['type' => 'severity', 'value' => (string) $c['severity']]) ?></td>
                                <td><?= $view->component('badge', ['type' => 'status', 'value' => (string) $c['status']]) ?></td>
                                <td class="small"><?= $view->e($c['lead_analyst_name'] ?? 'Unassigned') ?></td>
                                <td class="text-end ts-num"><?= (int) $c['artifact_count'] ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </div>

    <div class="col-lg-5">
        <div class="ts-card">
            <div class="ts-card-header">
                <h2 class="ts-card-title">
                    <?= $auth->hasPermission('audit.read') ? 'Recent Organization Activity' : 'My Recent Activity' ?>
                </h2>
                <?php if ($auth->hasPermission('audit.read')): ?>
                    <a href="/admin/audit" class="small">Open Audit Viewer</a>
                <?php else: ?>
                    <a href="/account" class="small">My History</a>
                <?php endif; ?>
            </div>
            <?php if ($recentActivity === []): ?>
                <p class="ts-muted small mb-0">No activity events recorded yet.</p>
            <?php else: ?>
                <div class="ts-table-wrap">
                    <table class="ts-table">
                        <thead>
                            <tr>
                                <th>Actor</th>
                                <th>Action</th>
                                <th>Result</th>
                                <th>Time</th>
                            </tr>
                        </thead>
                        <tbody>
                        <?php foreach ($recentActivity as $ev): ?>
                            <tr>
                                <td class="small"><?= $view->e($ev['actor_name'] ?? 'System') ?></td>
                                <td class="ts-mono small"><?= $view->e($ev['action']) ?></td>
                                <td><?= $view->component('badge', ['type' => 'result', 'value' => (string) $ev['result']]) ?></td>
                                <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $ev['occurred_at'], $auth->organizationTimezone, 'm-d H:i')) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>
