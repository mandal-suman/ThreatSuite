<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, mixed> $report */
/** @var array<string, mixed> $snapshot */
/** @var bool $caseModifiedAfter */
/** @var string|null $success */
/** @var string|null $error */

$uid = (string) $report['report_uid'];
$actions = '';
if ($auth->hasPermission('reports.export')) {
    $actions = '<a href="/reports/' . $view->e($uid) . '/export?format=html" class="btn btn-secondary btn-sm"><i data-lucide="download" width="15" height="15" aria-hidden="true"></i><span>Download HTML</span></a> '
        . '<a href="/reports/' . $view->e($uid) . '/export?format=pdf" class="btn btn-primary btn-sm"><i data-lucide="download" width="15" height="15" aria-hidden="true"></i><span>Export PDF</span></a>';
}
$c = $snapshot['case'] ?? [];
?>
<?= $view->component('page_header', [
    'title' => (string) $report['title'],
    'subtitle' => 'Immutable Snapshot · Generated ' . $view->formatTime((string) $report['generated_at'], $auth->organizationTimezone) . ' by ' . ($report['generated_by_name'] ?? 'System') . ' · SHA-256: ' . substr((string) $report['sha256_hash'], 0, 16) . '…',
    'actionsHtml' => $actions,
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if ($caseModifiedAfter): ?>
    <?= $view->component('alert_banner', ['type' => 'warning', 'message' => 'This case was updated after this report snapshot was generated. Generate a new snapshot version if you need recent changes reflected.']) ?>
<?php endif; ?>

<div class="ts-card mb-4">
    <div class="ts-card-header"><h2 class="ts-card-title">Case Metadata &amp; Executive Summary</h2></div>
    <dl class="row g-2 small mb-2">
        <dt class="col-3 ts-subtle">Case Key</dt><dd class="col-9 ts-mono"><?= $view->e($c['case_key'] ?? '') ?></dd>
        <dt class="col-3 ts-subtle">Title</dt><dd class="col-9"><?= $view->e($c['title'] ?? '') ?></dd>
        <dt class="col-3 ts-subtle">Severity / Status</dt><dd class="col-9"><?= $view->e(strtoupper((string) ($c['severity'] ?? ''))) ?> / <?= $view->e(strtoupper((string) ($c['status'] ?? ''))) ?></dd>
        <dt class="col-3 ts-subtle">Snapshot SHA-256</dt><dd class="col-9 ts-mono"><?= $view->e($report['sha256_hash']) ?></dd>
    </dl>
    <p class="mb-0 ts-pre-wrap"><?= $view->e($c['summary'] ?? '') ?></p>
</div>

<div class="ts-card mb-4">
    <div class="ts-card-header"><h2 class="ts-card-title">Evidence Manifest (<?= count($snapshot['artifacts'] ?? []) ?>)</h2></div>
    <div class="ts-table-wrap">
        <table class="ts-table">
            <thead><tr><th>Filename</th><th>Type</th><th class="text-end">Size</th><th>Integrity</th><th>SHA-256</th></tr></thead>
            <tbody>
            <?php foreach ($snapshot['artifacts'] ?? [] as $a): ?>
                <tr>
                    <td class="ts-mono small"><?= $view->e($a['original_filename']) ?></td>
                    <td class="small"><?= $view->e($a['artifact_type']) ?></td>
                    <td class="text-end ts-num small"><?= $view->e($view->formatBytes((int) $a['file_size'])) ?></td>
                    <td class="small"><?= $view->e($a['integrity_status']) ?></td>
                    <td class="ts-mono small"><?= $view->e($a['sha256_hash']) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<?php if (!empty($snapshot['analyst_conclusion'])): ?>
    <div class="ts-card mb-4">
        <div class="ts-card-header"><h2 class="ts-card-title">Analyst Conclusion</h2></div>
        <p class="mb-0 ts-pre-wrap"><?= $view->e($snapshot['analyst_conclusion']) ?></p>
    </div>
<?php endif; ?>
