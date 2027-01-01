<?php
/** @var \ThreatSuite\Core\View $view */
/** @var array{overall: string, checked_at_utc: string, checks: list<array{name: string, status: string, detail: string}>} $report */
$badge = static fn (string $s): string => match ($s) {
    'healthy' => 'ts-result-success',
    'degraded' => 'ts-status-pending',
    'unhealthy' => 'ts-severity-high',
    default => 'ts-status-open',
};
?>
<?= $view->component('page_header', [
    'title' => 'Operational Health',
    'subtitle' => 'Safe, secret-free telemetry for database, quarantine storage, job queue, worker heartbeats, and provider circuits. Checked ' . $report['checked_at_utc'] . ' UTC.',
]) ?>

<div class="ts-card mb-3">
    <div class="d-flex align-items-center justify-content-between">
        <span class="fw-semibold">Overall Platform Status</span>
        <span class="ts-pill <?= $badge($report['overall']) ?>"><?= $view->e(strtoupper($report['overall'])) ?></span>
    </div>
</div>

<div class="ts-card">
    <div class="table-responsive">
        <table class="table table-sm ts-table align-middle mb-0">
            <thead>
                <tr>
                    <th>Component</th>
                    <th>Status</th>
                    <th>Detail</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($report['checks'] as $c): ?>
                    <tr>
                        <td class="fw-semibold"><?= $view->e($c['name']) ?></td>
                        <td><span class="ts-pill <?= $badge($c['status']) ?>"><?= $view->e(strtoupper(str_replace('_', ' ', $c['status']))) ?></span></td>
                        <td class="small ts-muted"><?= $view->e($c['detail']) ?></td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
