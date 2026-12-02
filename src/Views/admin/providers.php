<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $providers */
/** @var array<string, array<string, mixed>> $registry */
/** @var string|null $success */
/** @var string|null $error */
?>
<?= $view->component('page_header', [
    'title' => 'External Intelligence Providers',
    'subtitle' => 'Configure tenant-scoped provider adapters, encrypted API credentials, daily quotas, and cache TTLs. Keys are never returned to the browser.',
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<div class="d-flex flex-column gap-3">
    <?php foreach ($providers as $p): ?>
        <?php $key = (string) $p['provider_key']; $def = $registry[$key] ?? []; ?>
        <div class="ts-card">
            <div class="ts-card-header">
                <div>
                    <h2 class="ts-card-title d-inline"><?= $view->e($p['display_name']) ?></h2>
                    <span class="ts-pill <?= ((int) $p['enabled'] === 1) ? 'ts-result-success' : 'ts-status-pending' ?> ms-2">
                        <?= ((int) $p['enabled'] === 1) ? 'Enabled' : 'Disabled' ?>
                    </span>
                    <span class="ts-pill ts-status-open ms-1"><?= $view->e(strtoupper((string) $p['credential_status'])) ?></span>
                </div>
                <div class="small ts-subtle">
                    Types: <span class="ts-mono"><?= $view->e(implode(', ', $def['supported_types'] ?? [])) ?></span> ·
                    Quota today: <span class="ts-num"><?= (int) $p['quota_used_today'] ?> / <?= (int) $p['daily_quota_limit'] ?></span>
                </div>
            </div>

            <div class="small ts-muted mb-3">
                <strong>Terms &amp; Visibility:</strong> <?= $view->e($def['terms_label'] ?? $p['terms_profile']) ?> ·
                Default visibility: <code class="ts-mono"><?= $view->e($p['visibility_default']) ?></code>
                <?php if (!empty($p['last_error_class'])): ?>
                    · <span class="text-warning">Last error: <?= $view->e($p['last_error_class']) ?></span>
                <?php endif; ?>
            </div>

            <?php if ($auth->hasPermission('enrichment.configure')): ?>
                <form method="post" action="/admin/providers/<?= $view->e($key) ?>/configure" class="row g-2 align-items-end">
                    <?= $view->csrfField() ?>
                    <div class="col-md-2">
                        <label class="form-label">State</label>
                        <select name="enabled" class="form-select form-select-sm">
                            <option value="0" <?= ((int) $p['enabled'] === 0) ? 'selected' : '' ?>>Disabled</option>
                            <option value="1" <?= ((int) $p['enabled'] === 1) ? 'selected' : '' ?>>Enabled</option>
                        </select>
                    </div>
                    <?php if ((int) $p['requires_api_key'] === 1): ?>
                        <div class="col-md-4">
                            <label class="form-label">API Credential (leave blank to keep existing)</label>
                            <input type="password" name="api_key" class="form-control form-control-sm ts-mono" autocomplete="new-password" placeholder="<?= $p['credential_status'] === 'configured' ? 'Configured (masked)' : 'Enter API key' ?>">
                        </div>
                    <?php endif; ?>
                    <div class="col-md-2">
                        <label class="form-label">Cache TTL (sec)</label>
                        <input type="number" name="cache_ttl_seconds" class="form-control form-control-sm" min="60" max="604800" value="<?= (int) $p['cache_ttl_seconds'] ?>">
                    </div>
                    <div class="col-md-2">
                        <label class="form-label">Daily Quota</label>
                        <input type="number" name="daily_quota_limit" class="form-control form-control-sm" min="1" max="100000" value="<?= (int) $p['daily_quota_limit'] ?>">
                    </div>
                    <div class="col-md-2 d-flex gap-1">
                        <button type="submit" class="btn btn-primary btn-sm flex-grow-1 justify-content-center">Save</button>
                    </div>
                </form>
                <div class="mt-2 d-flex gap-2">
                    <form method="post" action="/admin/providers/<?= $view->e($key) ?>/test" class="d-inline">
                        <?= $view->csrfField() ?>
                        <button type="submit" class="btn btn-secondary btn-sm">Test Connection</button>
                    </form>
                    <?php if ((int) $p['requires_api_key'] === 1 && $p['credential_status'] === 'configured'): ?>
                        <form method="post" action="/admin/providers/<?= $view->e($key) ?>/revoke" class="d-inline">
                            <?= $view->csrfField() ?>
                            <button type="submit" class="btn btn-outline-danger btn-sm">Revoke Credential</button>
                        </form>
                    <?php endif; ?>
                </div>
            <?php endif; ?>
        </div>
    <?php endforeach; ?>
</div>
