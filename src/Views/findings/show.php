<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, mixed> $finding */
/** @var list<array<string, mixed>> $dispositions */
/** @var string|null $success */
/** @var string|null $error */
$evRef = !empty($finding['evidence_ref_json']) ? json_decode((string) $finding['evidence_ref_json'], true) : null;
$details = !empty($finding['details_json']) ? json_decode((string) $finding['details_json'], true) : [];
?>
<?= $view->component('page_header', [
    'title' => (string) $finding['title'],
    'subtitle' => sprintf('%s · %s · Created %s UTC', $finding['source_module'], $finding['source_kind'], $finding['created_at']),
]) ?>

<?php if (!empty($success)): ?><?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?><?php endif; ?>
<?php if (!empty($error)): ?><?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?><?php endif; ?>

<div class="row g-3">
    <div class="col-lg-8">
        <div class="ts-card mb-3">
            <h2 class="ts-card-title mb-2">Explanation &amp; Provenance</h2>
            <p class="mb-2"><?= $view->e($finding['summary']) ?></p>
            <div class="row g-2 small">
                <div class="col-md-4"><strong>Severity:</strong> <span class="ts-pill ts-severity-<?= $view->e($finding['severity']) ?>"><?= $view->e(ucfirst($finding['severity'])) ?></span></div>
                <div class="col-md-4"><strong>Confidence:</strong> <?= $finding['confidence'] !== null ? ((int) $finding['confidence'] . '%') : 'Not scored' ?></div>
                <div class="col-md-4"><strong>Current Disposition:</strong> <?= $view->e(ucwords(str_replace('_', ' ', (string) $finding['current_disposition']))) ?></div>
                <?php if (!empty($finding['observed_value'])): ?>
                    <div class="col-12"><strong>Observed Value:</strong> <code class="ts-mono"><?= $view->e($finding['observed_value']) ?></code></div>
                <?php endif; ?>
                <?php if (!empty($finding['normalized_value'])): ?>
                    <div class="col-12"><strong>Normalized Value:</strong> <code class="ts-mono"><?= $view->e($finding['normalized_value']) ?></code></div>
                <?php endif; ?>
                <?php if (!empty($finding['rule_id'])): ?>
                    <div class="col-12"><strong>Rule:</strong> <code class="ts-mono"><?= $view->e($finding['rule_id']) ?> (v<?= $view->e($finding['rule_version'] ?? '1.0') ?>)</code></div>
                <?php endif; ?>
                <?php if (is_array($evRef)): ?>
                    <div class="col-12"><strong>Source Reference:</strong> Artifact #<?= (int) ($evRef['artifact_id'] ?? 0) ?> · <?= $view->e($evRef['locator_type'] ?? '') ?>: <code class="ts-mono"><?= $view->e($evRef['locator_value'] ?? '') ?></code></div>
                <?php endif; ?>
                <?php if (!empty($finding['limitations'])): ?>
                    <div class="col-12 text-warning"><strong>Limitations:</strong> <?= $view->e($finding['limitations']) ?></div>
                <?php endif; ?>
            </div>
        </div>

        <?php if (!empty($details)): ?>
            <div class="ts-card mb-3">
                <h2 class="ts-card-title mb-2">Structured Detail</h2>
                <pre class="ts-mono small mb-0 p-2 border rounded"><?= $view->e(json_encode($details, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}') ?></pre>
            </div>
        <?php endif; ?>
    </div>

    <div class="col-lg-4">
        <?php if (!empty($finding['case_id'])): ?>
            <div class="ts-card mb-3">
                <a href="/cases/<?= (int) $finding['case_id'] ?>" class="btn btn-secondary btn-sm w-100">Back to Case <?= $view->e($finding['case_key'] ?? '') ?></a>
            </div>
        <?php endif; ?>

        <?php if ($auth->hasPermission('cases.update')): ?>
            <div class="ts-card mb-3">
                <h2 class="ts-card-title mb-2">Record Analyst Disposition</h2>
                <form method="post" action="/findings/<?= $view->e($finding['finding_uid']) ?>/disposition">
                    <?= $view->csrfField() ?>
                    <div class="mb-2">
                        <label class="form-label">Disposition</label>
                        <select name="disposition" class="form-select form-select-sm" required>
                            <?php foreach (['needs_review', 'relevant', 'expected_benign', 'false_positive', 'unreviewed'] as $d): ?>
                                <option value="<?= $d ?>" <?= ($finding['current_disposition'] === $d) ? 'selected' : '' ?>><?= ucwords(str_replace('_', ' ', $d)) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="mb-2">
                        <label class="form-label">Reason / Evidence Basis</label>
                        <textarea name="reason" class="form-control form-control-sm" rows="3" required minlength="3" maxlength="500"></textarea>
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm w-100">Save Disposition</button>
                </form>
            </div>
        <?php endif; ?>

        <div class="ts-card">
            <h2 class="ts-card-title mb-2">Disposition History</h2>
            <?php if ($dispositions === []): ?>
                <div class="small ts-subtle">No analyst dispositions recorded yet.</div>
            <?php else: ?>
                <ul class="list-unstyled small mb-0 d-flex flex-column gap-2">
                    <?php foreach ($dispositions as $d): ?>
                        <li class="border-bottom pb-2">
                            <strong><?= $view->e($d['previous_disposition'] ?? 'none') ?> → <?= $view->e($d['new_disposition']) ?></strong>
                            <div><?= $view->e($d['reason']) ?></div>
                            <div class="ts-subtle"><?= $view->e($d['actor_name'] ?? 'User') ?> · <?= $view->e($d['decided_at']) ?> UTC</div>
                        </li>
                    <?php endforeach; ?>
                </ul>
            <?php endif; ?>
        </div>
    </div>
</div>
