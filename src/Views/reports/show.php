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
    $actions = '<a href="/reports/' . $view->e($uid) . '/export?format=json" class="btn btn-secondary btn-sm"><i data-lucide="file-json" width="15" height="15" aria-hidden="true"></i><span>JSON Bundle</span></a> '
        . '<a href="/reports/' . $view->e($uid) . '/export?format=html" class="btn btn-secondary btn-sm"><i data-lucide="download" width="15" height="15" aria-hidden="true"></i><span>Download HTML</span></a> '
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

<div class="row g-4 mb-4">
    <div class="col-lg-6">
        <div class="ts-card h-100">
            <div class="ts-card-header">
                <h2 class="ts-card-title">Approval / Sign-Off</h2>
                <span class="ts-pill ts-status-open"><?= $view->e(strtoupper((string) ($report['approval_status'] ?? 'draft'))) ?></span>
            </div>
            <?php if ($auth->hasPermission('reports.export')): ?>
                <form method="post" action="/reports/<?= $view->e($uid) ?>/approve" class="mb-3">
                    <?= $view->csrfField() ?>
                    <div class="row g-2 align-items-end">
                        <div class="col-md-4"><select name="decision" class="form-select form-select-sm"><option value="approved">Approved</option><option value="changes_requested">Changes Requested</option><option value="rejected">Rejected</option></select></div>
                        <div class="col-md-5"><input type="text" name="comment" class="form-control form-control-sm" placeholder="Reviewer comment"></div>
                        <div class="col-md-3"><button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Record</button></div>
                    </div>
                </form>
            <?php endif; ?>
            <?php if (!empty($approvals)): ?>
                <ul class="list-unstyled small mb-0 d-flex flex-column gap-2">
                    <?php foreach ($approvals as $ap): ?>
                        <li class="border-bottom pb-1">
                            <strong><?= $view->e(strtoupper((string) $ap['decision'])) ?></strong> — <?= $view->e($ap['actor_name'] ?? 'Reviewer') ?> (<?= $view->e($ap['decided_at']) ?> UTC)
                            <?php if (!empty($ap['comment'])): ?><div class="ts-muted"><?= $view->e($ap['comment']) ?></div><?php endif; ?>
                        </li>
                    <?php endforeach; ?>
                </ul>
            <?php else: ?>
                <div class="small ts-subtle">No sign-off decisions recorded yet.</div>
            <?php endif; ?>
        </div>
    </div>
    <div class="col-lg-6">
        <div class="ts-card h-100">
            <div class="ts-card-header"><h2 class="ts-card-title">Source Attributions &amp; Notices</h2></div>
            <ul class="small ts-muted mb-0">
                <?php foreach (($attributions ?? []) as $attr): ?>
                    <li><?= $view->e($attr) ?></li>
                <?php endforeach; ?>
            </ul>
        </div>
    </div>
</div>
