<?php
/** @var \ThreatSuite\Core\View $view */
/** @var array{retention_days: int, cutoff_utc: string, eligible_count: int, protected_by_hold_count: int, eligible: list<array<string, mixed>>} $report */
?>
<?= $view->component('page_header', [
    'title' => 'Evidence Retention Dry-Run Preview',
    'subtitle' => 'Preview artifacts eligible for expiry under your selected window. Legal holds always override ordinary expiry. No files are deleted by this preview.',
]) ?>

<form method="get" action="/admin/retention" class="ts-card mb-3">
    <div class="row g-2 align-items-end">
        <div class="col-md-3">
            <label for="retDays" class="form-label">Retention Window (Days)</label>
            <input id="retDays" type="number" name="days" min="1" max="3650" class="form-control form-control-sm" value="<?= (int) $report['retention_days'] ?>">
        </div>
        <div class="col-md-2">
            <button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Run Dry-Run</button>
        </div>
        <div class="col-md-7 small ts-subtle">Cutoff: <span class="ts-mono"><?= $view->e($report['cutoff_utc']) ?> UTC</span></div>
    </div>
</form>

<div class="row g-3 mb-3">
    <div class="col-md-6"><div class="ts-card"><div class="small ts-subtle">Eligible for Expiry</div><div class="ts-kpi-value"><?= (int) $report['eligible_count'] ?></div></div></div>
    <div class="col-md-6"><div class="ts-card"><div class="small ts-subtle">Protected by Legal Hold</div><div class="ts-kpi-value text-success"><?= (int) $report['protected_by_hold_count'] ?></div></div></div>
</div>

<div class="ts-card">
    <?php if ($report['eligible'] === []): ?>
        <?= $view->component('empty_state', ['title' => 'No artifacts eligible for expiry', 'message' => 'All artifacts are within the retention window or protected by legal hold.', 'icon' => 'shield-check']) ?>
    <?php else: ?>
        <div class="ts-table-wrap"><table class="ts-table"><thead><tr><th>Artifact</th><th>Case</th><th>Size</th><th>Ingested (UTC)</th></tr></thead><tbody>
            <?php foreach ($report['eligible'] as $e): ?>
                <tr>
                    <td class="small ts-mono"><?= $view->e($e['original_filename']) ?></td>
                    <td class="small"><a href="/cases/<?= (int) $e['case_id'] ?>">Case #<?= (int) $e['case_id'] ?></a></td>
                    <td class="ts-num small"><?= $view->e($view->formatBytes((int) $e['file_size'])) ?></td>
                    <td class="ts-mono small ts-subtle"><?= $view->e($e['ingested_at']) ?></td>
                </tr>
            <?php endforeach; ?>
        </tbody></table></div>
    <?php endif; ?>
</div>
