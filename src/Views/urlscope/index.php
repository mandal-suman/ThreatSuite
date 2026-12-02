<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $analyses */
/** @var list<array<string, mixed>> $cases */
/** @var int $selectedCaseId */
/** @var string $prefillUrl */
/** @var string|null $success */
/** @var string|null $error */
?>
<?= $view->component('page_header', [
    'title' => 'URLScope — Suspicious URL Investigation',
    'subtitle' => 'Passively inspect URL structure, IDN/punycode lookalikes, lexical lures, and optionally inspect redirect headers via SSRF-hardened fetcher.',
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<?php if ($auth->hasPermission('analysis.run')): ?>
    <form method="post" action="/urlscope/analyze" class="ts-card mb-4" data-ts-submit-lock="1">
        <?= $view->csrfField() ?>
        <div class="ts-card-header"><h2 class="ts-card-title">Analyze Suspicious URL</h2></div>
        <div class="row g-3">
            <div class="col-md-4">
                <label for="usCase" class="form-label">Target Case <span class="ts-subtle">(Required)</span></label>
                <select id="usCase" name="case_id" class="form-select form-select-sm" required>
                    <option value="">Select a case...</option>
                    <?php foreach ($cases as $c): ?>
                        <option value="<?= (int) $c['id'] ?>" <?= ($selectedCaseId === (int) $c['id']) ? 'selected' : '' ?>>
                            <?= $view->e($c['case_key']) ?> — <?= $view->e($c['title']) ?>
                        </option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-8">
                <label for="usUrl" class="form-label">Target URL (supports defanged hxxps:// or [.] ) <span class="ts-subtle">(Required)</span></label>
                <input type="text" id="usUrl" name="url" class="form-control form-control-sm ts-mono" required value="<?= $view->e($prefillUrl) ?>" placeholder="https://login.example.com/verify">
            </div>
            <div class="col-12 d-flex flex-wrap justify-content-between align-items-center gap-2">
                <div class="form-check">
                    <input class="form-check-input" type="checkbox" name="inspect_redirects" value="1" id="usInspectRedirects">
                    <label class="form-check-label small ts-muted" for="usInspectRedirects">
                        Inspect HTTP redirect headers &amp; TLS metadata (SSRF-hardened HEAD-only fetch; blocks private/loopback/metadata IPs; never renders HTML or executes JS)
                    </label>
                </div>
                <button type="submit" class="btn btn-primary btn-sm">Analyze URL</button>
            </div>
        </div>
    </form>
<?php endif; ?>

<div class="ts-card">
    <div class="ts-card-header"><h2 class="ts-card-title">Recent URLScope Analyses</h2></div>
    <?php if ($analyses === []): ?>
        <?= $view->component('empty_state', [
            'title' => 'No URL analyses recorded yet',
            'message' => 'Paste a URL or pivot from EnvelopeX to inspect lexical structure and optional redirect headers.',
            'icon' => 'link',
        ]) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead><tr><th>Redacted URL</th><th>Case</th><th>Host</th><th>Redirects</th><th>Analyzed</th><th class="text-end">Inspect</th></tr></thead>
                <tbody>
                <?php foreach ($analyses as $a): ?>
                    <tr>
                        <td><a href="/urlscope/<?= $view->e($a['analysis_uid']) ?>" class="ts-mono small text-decoration-none text-break"><?= $view->e($a['redacted_url']) ?></a></td>
                        <td><a href="/cases/<?= (int) $a['case_id'] ?>" class="ts-mono small text-decoration-none"><?= $view->e($a['case_key']) ?></a></td>
                        <td class="ts-mono small"><?= $view->e($a['host']) ?></td>
                        <td class="small"><?= ((int) $a['redirect_inspected'] === 1) ? (((int) $a['ssrf_blocked'] === 1) ? 'SSRF Blocked' : 'Inspected') : 'Passive only' ?></td>
                        <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $a['analyzed_at'], $auth->organizationTimezone)) ?></td>
                        <td class="text-end"><a href="/urlscope/<?= $view->e($a['analysis_uid']) ?>" class="btn btn-secondary btn-sm">Open</a></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>
