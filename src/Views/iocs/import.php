<?php
/** @var \ThreatSuite\Core\View $view */
/** @var array<string, mixed>|null $preview */
/** @var string $format */
/** @var string $defaultTlp */
/** @var string $rawPayload */
/** @var string|null $error */
/** @var string|null $success */
?>
<?= $view->component('page_header', [
    'title' => 'Bulk Import — IOCVault',
    'subtitle' => 'Preview, validate, deduplicate, and preserve original first-seen/last-seen timestamps before committing.',
]) ?>

<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>
<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>

<form method="post" action="/iocs/import" enctype="multipart/form-data" class="ts-card mb-4" data-ts-submit-lock="1">
    <?= $view->csrfField() ?>
    <div class="row g-3 mb-3">
        <div class="col-md-3">
            <label for="impFormat" class="form-label">Format</label>
            <select id="impFormat" name="format" class="form-select form-select-sm">
                <option value="csv" <?= $format === 'csv' ? 'selected' : '' ?>>CSV (header: indicator_type,value,...)</option>
                <option value="json" <?= $format === 'json' ? 'selected' : '' ?>>JSON array</option>
                <option value="stix21" <?= $format === 'stix21' ? 'selected' : '' ?>>STIX 2.1 Bundle (supported subset)</option>
            </select>
        </div>
        <div class="col-md-3">
            <label for="impTlp" class="form-label">Default TLP</label>
            <select id="impTlp" name="default_tlp" class="form-select form-select-sm">
                <?php foreach (['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'] as $tlp): ?>
                    <option value="<?= $tlp ?>" <?= $defaultTlp === $tlp ? 'selected' : '' ?>><?= $tlp ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-6">
            <label for="impFile" class="form-label">Upload CSV/JSON File (Optional, max 2 MB)</label>
            <input type="file" id="impFile" name="import_file" class="form-control form-control-sm" accept=".csv,.json,.txt">
        </div>
        <div class="col-12">
            <label for="impRaw" class="form-label">Or Paste CSV / JSON Rows</label>
            <textarea id="impRaw" name="raw_payload" rows="7" class="form-control ts-mono" placeholder="indicator_type,value,threat_level,confidence,tlp,first_seen,tags&#10;domain,phish.example.com,high,80,TLP:AMBER,2026-11-10 08:00:00,phishing;lure"><?= $view->e($rawPayload) ?></textarea>
        </div>
    </div>
    <div class="d-flex gap-2">
        <button type="submit" name="action" value="preview" class="btn btn-primary btn-sm">Run Dry-Run Preview</button>
        <?php if ($preview !== null && $preview['valid_rows'] !== []): ?>
            <button type="submit" name="action" value="commit" class="btn btn-success btn-sm">Commit <?= count($preview['valid_rows']) ?> Valid Row(s)</button>
        <?php endif; ?>
        <a href="/iocs" class="btn btn-secondary btn-sm">Back to IOCVault</a>
    </div>
</form>

<?php if ($preview !== null): ?>
    <div class="row g-3 mb-4">
        <div class="col-md-3"><div class="ts-card"><div class="small ts-subtle">Total Rows</div><div class="ts-kpi-value"><?= (int) $preview['total_rows'] ?></div></div></div>
        <div class="col-md-3"><div class="ts-card"><div class="small ts-subtle">New Indicators</div><div class="ts-kpi-value text-success"><?= (int) $preview['new_count'] ?></div></div></div>
        <div class="col-md-3"><div class="ts-card"><div class="small ts-subtle">Duplicates / Existing</div><div class="ts-kpi-value text-warning"><?= (int) $preview['existing_duplicates'] ?></div></div></div>
        <div class="col-md-3"><div class="ts-card"><div class="small ts-subtle">Rejected Rows</div><div class="ts-kpi-value text-danger"><?= count($preview['rejected_rows']) ?></div></div></div>
    </div>

    <?php if ($preview['rejected_rows'] !== []): ?>
        <div class="ts-card mb-4">
            <div class="ts-card-header"><h2 class="ts-card-title text-danger">Rejected Rows</h2></div>
            <div class="ts-table-wrap">
                <table class="ts-table">
                    <thead><tr><th>Row #</th><th>Input</th><th>Validation Error</th></tr></thead>
                    <tbody>
                    <?php foreach ($preview['rejected_rows'] as $rej): ?>
                        <tr>
                            <td class="ts-num"><?= (int) $rej['row_num'] ?></td>
                            <td class="ts-mono small"><?= $view->e($rej['raw']) ?></td>
                            <td class="small text-danger"><?= $view->e($rej['reason']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endif; ?>

    <?php if ($preview['valid_rows'] !== []): ?>
        <div class="ts-card">
            <div class="ts-card-header"><h2 class="ts-card-title">Normalized Preview (First 100 Rows)</h2></div>
            <div class="ts-table-wrap">
                <table class="ts-table">
                    <thead><tr><th>Type</th><th>Normalized Value</th><th>Status</th><th>Threat</th><th>TLP</th><th>First Seen (UTC)</th></tr></thead>
                    <tbody>
                    <?php foreach (array_slice($preview['valid_rows'], 0, 100) as $vr): ?>
                        <tr>
                            <td class="ts-mono small"><?= $view->e($vr['indicator_type']) ?></td>
                            <td class="ts-mono small"><?= $view->e($vr['normalized_value']) ?></td>
                            <td class="small"><?= $vr['is_existing'] ? 'Merge existing' : 'New IOC' ?></td>
                            <td class="small"><?= $view->e($vr['threat_level']) ?></td>
                            <td class="ts-mono small"><?= $view->e($vr['tlp']) ?></td>
                            <td class="ts-num small"><?= $view->e($vr['first_seen_at']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endif; ?>
<?php endif; ?>
