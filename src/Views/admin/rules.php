<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, array<string, mixed>> $rules */
/** @var array<string, array<string, mixed>> $techniques */
/** @var list<array<string, mixed>> $suppressions */
/** @var array<string, mixed>|null $dryRunResult */
/** @var string $rulesetVersion */
/** @var string|null $success */
/** @var string|null $error */
?>
<?= $view->component('page_header', [
    'title' => 'Governed Detection Rules & Suppressions',
    'subtitle' => "Versioned ruleset v{$rulesetVersion} with offline MITRE ATT&CK reference metadata and expiring scoped suppressions. Zero eval() or arbitrary code.",
]) ?>

<?php if (!empty($success)): ?><?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?><?php endif; ?>
<?php if (!empty($error)): ?><?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?><?php endif; ?>

<div class="ts-card mb-4">
    <div class="ts-card-header"><h2 class="ts-card-title">Built-In Versioned Rules</h2></div>
    <div class="ts-table-wrap">
        <table class="ts-table">
            <thead><tr><th>Rule ID / Version</th><th>Module</th><th>Description &amp; Limitations</th><th>Severity</th><th>MITRE ATT&amp;CK Ref</th></tr></thead>
            <tbody>
            <?php foreach ($rules as $r): ?>
                <?php $tech = !empty($r['mitre_technique_id']) ? ($techniques[$r['mitre_technique_id']] ?? null) : null; ?>
                <tr>
                    <td class="ts-mono small fw-semibold"><?= $view->e($r['rule_id']) ?><div class="ts-subtle">v<?= $view->e($r['rule_version']) ?></div></td>
                    <td class="small"><?= $view->e($r['module_key']) ?></td>
                    <td class="small">
                        <div class="fw-semibold"><?= $view->e($r['name']) ?></div>
                        <div class="ts-muted"><?= $view->e($r['description']) ?></div>
                        <div class="ts-subtle">Limitation: <?= $view->e($r['limitations'] ?? '') ?></div>
                    </td>
                    <td><?= $view->component('badge', ['type' => 'severity', 'value' => (string) $r['default_severity']]) ?></td>
                    <td class="small">
                        <?php if ($tech !== null): ?>
                            <a href="<?= $view->e($tech['url']) ?>" target="_blank" rel="noopener noreferrer" class="ts-mono"><?= $view->e($tech['id']) ?></a>
                            <div class="ts-subtle"><?= $view->e($tech['name']) ?> (<?= $view->e($r['mitre_mapping_confidence'] ?? 'low') ?>)</div>
                        <?php else: ?>
                            <span class="ts-subtle">—</span>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<div class="ts-card mb-4">
    <div class="ts-card-header"><h2 class="ts-card-title">Rule Suppressions (Expiring, Scoped, Audited)</h2></div>
    <?php if ($auth->hasPermission('settings.manage')): ?>
        <form method="post" action="/admin/rules/suppressions" class="row g-2 align-items-end mb-3">
            <?= $view->csrfField() ?>
            <div class="col-md-2"><label class="form-label">Rule ID</label><select name="rule_id" class="form-select form-select-sm"><?php foreach ($rules as $r): ?><option value="<?= $view->e($r['rule_id']) ?>"><?= $view->e($r['rule_id']) ?></option><?php endforeach; ?></select></div>
            <div class="col-md-2"><label class="form-label">Match Field</label><input type="text" name="match_field" class="form-control form-control-sm ts-mono" placeholder="src_ip" required></div>
            <div class="col-md-2"><label class="form-label">Match Value</label><input type="text" name="match_value" class="form-control form-control-sm ts-mono" placeholder="203.0.113.5" required></div>
            <div class="col-md-3"><label class="form-label">Reason (Required)</label><input type="text" name="reason" class="form-control form-control-sm" required minlength="5" placeholder="Authorized scanner host"></div>
            <div class="col-md-2"><label class="form-label">Expires (UTC, max 365d)</label><input type="date" name="expires_at" class="form-control form-control-sm" value="<?= gmdate('Y-m-d', time() + 30 * 86400) ?>" required></div>
            <div class="col-md-1"><button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Add</button></div>
        </form>
    <?php endif; ?>
    <?php if ($suppressions === []): ?>
        <p class="small ts-muted mb-0">No rule suppressions configured.</p>
    <?php else: ?>
        <div class="ts-table-wrap"><table class="ts-table"><thead><tr><th>Rule</th><th>Condition</th><th>Reason</th><th>Expires (UTC)</th></tr></thead><tbody>
            <?php foreach ($suppressions as $sp): ?>
                <tr>
                    <td class="ts-mono small"><?= $view->e($sp['rule_id']) ?></td>
                    <td class="ts-mono small"><?= $view->e($sp['match_field']) ?> = <?= $view->e($sp['match_value']) ?></td>
                    <td class="small"><?= $view->e($sp['reason']) ?></td>
                    <td class="ts-mono small ts-subtle"><?= $view->e($sp['expires_at']) ?></td>
                </tr>
            <?php endforeach; ?>
        </tbody></table></div>
    <?php endif; ?>
</div>
