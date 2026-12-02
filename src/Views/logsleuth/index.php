<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $analyses */
/** @var list<array<string, mixed>> $cases */
/** @var int $selectedCaseId */
/** @var list<string> $timezones */
/** @var string|null $success */
/** @var string|null $error */
?>
<?= $view->component('page_header', [
    'title' => 'LogSleuth — Security Log Investigation',
    'subtitle' => 'Ingest Apache, Nginx, Linux auth.log/SSH, or Syslog files into Evidence Vault and detect behavioral anomalies.',
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<?php if ($auth->hasPermission('analysis.run')): ?>
    <form method="post" action="/logsleuth/analyze" enctype="multipart/form-data" class="ts-card mb-4" data-ts-submit-lock="1" data-loading-label="Parsing Log...">
        <?= $view->csrfField() ?>
        <div class="ts-card-header"><h2 class="ts-card-title">Ingest &amp; Parse Security Log</h2></div>
        <div class="row g-3 align-items-end">
            <div class="col-md-4">
                <label for="lsCase" class="form-label">Target Case <span class="ts-subtle">(Required)</span></label>
                <select id="lsCase" name="case_id" class="form-select form-select-sm" required>
                    <option value="">Select a case...</option>
                    <?php foreach ($cases as $c): ?>
                        <option value="<?= (int) $c['id'] ?>" <?= ($selectedCaseId === (int) $c['id']) ? 'selected' : '' ?>>
                            <?= $view->e($c['case_key']) ?> — <?= $view->e($c['title']) ?>
                        </option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-4">
                <label for="lsFile" class="form-label">Log File (.log, .txt) <span class="ts-subtle">(Required)</span></label>
                <input type="file" id="lsFile" name="log_file" class="form-control form-control-sm" accept=".log,.txt" required>
            </div>
            <div class="col-md-2">
                <label for="lsFormat" class="form-label">Parser Format</label>
                <select id="lsFormat" name="format" class="form-select form-select-sm">
                    <option value="auto">Auto-detect</option>
                    <option value="apache_access">Apache Access</option>
                    <option value="nginx_access">Nginx Access</option>
                    <option value="linux_auth">Linux auth.log / SSH</option>
                    <option value="syslog">Generic Syslog</option>
                </select>
            </div>
            <div class="col-md-2">
                <label for="lsTz" class="form-label">Source Timezone</label>
                <select id="lsTz" name="assumed_timezone" class="form-select form-select-sm">
                    <?php foreach ($timezones as $tz): ?>
                        <option value="<?= $view->e($tz) ?>" <?= ($tz === $auth->organizationTimezone) ? 'selected' : '' ?>><?= $view->e($tz) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-3">
                <label for="lsThresh" class="form-label">Brute-Force Threshold (Failures)</label>
                <input type="number" id="lsThresh" name="auth_fail_threshold" class="form-control form-control-sm" min="2" max="1000" value="5">
            </div>
            <div class="col-md-3">
                <label for="lsWin" class="form-label">Burst Window (Seconds)</label>
                <input type="number" id="lsWin" name="auth_fail_window_seconds" class="form-control form-control-sm" min="30" max="86400" value="300">
            </div>
            <div class="col-md-6 text-end">
                <button type="submit" class="btn btn-primary btn-sm">Quarantine &amp; Parse Log</button>
            </div>
        </div>
    </form>
<?php endif; ?>

<div class="ts-card">
    <div class="ts-card-header"><h2 class="ts-card-title">Recent LogSleuth Analyses</h2></div>
    <?php if ($analyses === []): ?>
        <?= $view->component('empty_state', [
            'title' => 'No log analyses recorded yet',
            'message' => 'Upload an Apache, Nginx, auth.log, or syslog file linked to a case above.',
            'icon' => 'file-search',
        ]) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead>
                    <tr><th>Log File</th><th>Case</th><th>Format</th><th class="text-end">Parsed / Total</th><th>Analyzed</th><th class="text-end">Inspect</th></tr>
                </thead>
                <tbody>
                <?php foreach ($analyses as $a): ?>
                    <tr>
                        <td><a href="/logsleuth/<?= $view->e($a['analysis_uid']) ?>" class="fw-semibold text-decoration-none ts-mono"><?= $view->e($a['original_filename']) ?></a></td>
                        <td><a href="/cases/<?= (int) $a['case_id'] ?>" class="ts-mono small text-decoration-none"><?= $view->e($a['case_key']) ?></a></td>
                        <td class="ts-mono small"><?= $view->e($a['parser_format']) ?></td>
                        <td class="text-end ts-num small"><?= (int) $a['parsed_lines'] ?> / <?= (int) $a['total_lines'] ?> (<?= (int) $a['skipped_lines'] ?> skipped)</td>
                        <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $a['analyzed_at'], $auth->organizationTimezone)) ?></td>
                        <td class="text-end"><a href="/logsleuth/<?= $view->e($a['analysis_uid']) ?>" class="btn btn-secondary btn-sm">Open</a></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>
