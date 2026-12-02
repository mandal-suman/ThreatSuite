<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, mixed> $org */
/** @var array<string, string> $settings */
/** @var list<array<string, mixed>> $history */
/** @var list<array<string, mixed>> $allOrgs */
/** @var list<string> $timezones */
/** @var string|null $success */
/** @var string|null $error */
?>
<?= $view->component('page_header', [
    'title' => 'Organization Profile & Governance',
    'subtitle' => 'Manage tenant identity, timezone, evidence/audit retention, upload policy, and review settings history.',
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<div class="row g-4">
    <div class="col-lg-6">
        <div class="ts-card mb-4">
            <div class="ts-card-header">
                <h2 class="ts-card-title">Organization Identity</h2>
                <?= $view->component('badge', ['type' => 'status', 'value' => (string) $org['status']]) ?>
            </div>
            <form method="post" action="/admin/organization/profile" data-ts-submit-lock="1">
                <?= $view->csrfField() ?>
                <div class="mb-3">
                    <label for="orgName" class="form-label">Organization Name <span class="ts-subtle">(Required)</span></label>
                    <input type="text" id="orgName" name="name" class="form-control" required value="<?= $view->e($org['name']) ?>" <?= !$auth->hasPermission('organization.update') ? 'disabled' : '' ?>>
                </div>
                <div class="row g-3 mb-3">
                    <div class="col-md-6">
                        <label for="orgSlug" class="form-label">Identifier Slug</label>
                        <input type="text" id="orgSlug" class="form-control ts-mono" value="<?= $view->e($org['slug']) ?>" disabled>
                    </div>
                    <div class="col-md-6">
                        <label for="orgContact" class="form-label">Contact Email <span class="ts-subtle">(Required)</span></label>
                        <input type="email" id="orgContact" name="contact_email" class="form-control" required value="<?= $view->e($org['contact_email']) ?>" <?= !$auth->hasPermission('organization.update') ? 'disabled' : '' ?>>
                    </div>
                </div>
                <div class="row g-3 mb-3">
                    <div class="col-md-6">
                        <label for="orgWebsite" class="form-label">Website</label>
                        <input type="url" id="orgWebsite" name="website" class="form-control" value="<?= $view->e($org['website'] ?? '') ?>" placeholder="https://security.example.org" <?= !$auth->hasPermission('organization.update') ? 'disabled' : '' ?>>
                    </div>
                    <div class="col-md-6">
                        <label for="orgLocale" class="form-label">Locale</label>
                        <input type="text" id="orgLocale" name="locale" class="form-control" value="<?= $view->e($org['locale']) ?>" <?= !$auth->hasPermission('organization.update') ? 'disabled' : '' ?>>
                    </div>
                </div>
                <div class="mb-3">
                    <label for="orgTimezone" class="form-label">Display Timezone <span class="ts-subtle">(Stored UTC)</span></label>
                    <select id="orgTimezone" name="timezone" class="form-select" <?= !$auth->hasPermission('organization.update') ? 'disabled' : '' ?>>
                        <?php foreach ($timezones as $tz): ?>
                            <option value="<?= $view->e($tz) ?>" <?= ($org['timezone'] === $tz) ? 'selected' : '' ?>><?= $view->e($tz) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <?php if ($auth->hasPermission('organization.update')): ?>
                    <button type="submit" class="btn btn-primary btn-sm">Save Profile</button>
                <?php endif; ?>
            </form>
        </div>

        <?php if ($auth->hasPermission('organization.update')): ?>
            <div class="ts-card mb-4">
                <div class="ts-card-header"><h2 class="ts-card-title">Organization Logo</h2></div>
                <div class="d-flex align-items-center gap-3 mb-3">
                    <?php if (!empty($org['logo_storage_key'])): ?>
                        <img src="/organization/logo" alt="Organization logo" width="48" height="48" class="rounded border object-fit-contain">
                    <?php else: ?>
                        <div class="ts-brand-mark ts-brand-mark-lg"><i data-lucide="building-2" width="22" height="22"></i></div>
                    <?php endif; ?>
                    <div class="small ts-muted">Stored outside webroot with MIME &amp; dimension validation (PNG/JPEG/WebP, max 1 MB, 1024×1024).</div>
                </div>
                <form method="post" action="/admin/organization/logo" enctype="multipart/form-data" class="d-flex gap-2">
                    <?= $view->csrfField() ?>
                    <input type="file" name="logo" class="form-control form-control-sm" accept="image/png,image/jpeg,image/webp" required>
                    <button type="submit" class="btn btn-secondary btn-sm">Upload</button>
                </form>
            </div>
        <?php endif; ?>
    </div>

    <div class="col-lg-6">
        <div class="ts-card mb-4">
            <div class="ts-card-header"><h2 class="ts-card-title">Retention, Upload &amp; Security Policy</h2></div>
            <form method="post" action="/admin/organization/settings" data-ts-submit-lock="1">
                <?= $view->csrfField() ?>
                <div class="row g-3 mb-3">
                    <div class="col-md-6">
                        <label for="evRetention" class="form-label">Evidence Retention (Days)</label>
                        <input type="number" id="evRetention" name="evidence_retention_days" class="form-control" min="7" max="3650" value="<?= (int) $settings['evidence_retention_days'] ?>" <?= !$auth->hasPermission('settings.manage') ? 'disabled' : '' ?>>
                    </div>
                    <div class="col-md-6">
                        <label for="audRetention" class="form-label">Audit Retention (Days)</label>
                        <input type="number" id="audRetention" name="audit_retention_days" class="form-control" min="30" max="3650" value="<?= (int) $settings['audit_retention_days'] ?>" <?= !$auth->hasPermission('settings.manage') ? 'disabled' : '' ?>>
                    </div>
                    <div class="col-md-6">
                        <label for="maxUploadMb" class="form-label">Max Upload Size (MB)</label>
                        <input type="number" id="maxUploadMb" name="max_upload_mb" class="form-control" min="1" max="50" value="<?= (int) ceil(((int) $settings['max_upload_bytes']) / 1048576) ?>" <?= !$auth->hasPermission('settings.manage') ? 'disabled' : '' ?>>
                    </div>
                    <div class="col-md-6">
                        <label for="idleMin" class="form-label">Session Idle Timeout (Min)</label>
                        <input type="number" id="idleMin" name="session_idle_minutes" class="form-control" min="5" max="240" value="<?= (int) $settings['session_idle_minutes'] ?>" <?= !$auth->hasPermission('settings.manage') ? 'disabled' : '' ?>>
                    </div>
                </div>
                <div class="mb-3">
                    <label for="allowedExts" class="form-label">Allowed Evidence Extensions <span class="ts-subtle">(Comma-separated from safe pool: eml,log,txt,csv,json)</span></label>
                    <input type="text" id="allowedExts" name="allowed_file_types" class="form-control ts-mono" value="<?= $view->e($settings['allowed_file_types']) ?>" <?= !$auth->hasPermission('settings.manage') ? 'disabled' : '' ?>>
                </div>
                <?php if ($auth->hasPermission('settings.manage')): ?>
                    <button type="submit" class="btn btn-primary btn-sm">Update Governance Settings</button>
                <?php endif; ?>
            </form>
        </div>

        <div class="ts-card">
            <div class="ts-card-header"><h2 class="ts-card-title">Settings &amp; Profile History</h2></div>
            <div class="ts-table-wrap ts-table-scroll-sm">
                <table class="ts-table">
                    <thead>
                        <tr><th>Setting</th><th>New Value</th><th>Changed By</th><th>Time</th></tr>
                    </thead>
                    <tbody>
                    <?php foreach ($history as $h): ?>
                        <tr>
                            <td class="ts-mono small"><?= $view->e($h['setting_key']) ?></td>
                            <td class="ts-mono small"><?= $view->e($h['new_value']) ?></td>
                            <td class="small"><?= $view->e($h['actor_name'] ?? 'Setup') ?></td>
                            <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $h['changed_at'], $auth->organizationTimezone)) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<?php if ($auth->hasPermission('organization.manage_all')): ?>
    <div class="ts-card mt-4">
        <div class="ts-card-header"><h2 class="ts-card-title">Platform Owner — Organization Tenant Registry</h2></div>
        <form method="post" action="/admin/platform/organizations" class="row g-2 mb-3 align-items-end">
            <?= $view->csrfField() ?>
            <div class="col-md-3">
                <label class="form-label">New Org Name</label>
                <input type="text" name="name" class="form-control form-control-sm" required>
            </div>
            <div class="col-md-2">
                <label class="form-label">Slug</label>
                <input type="text" name="slug" class="form-control form-control-sm ts-mono" required pattern="[a-z0-9][a-z0-9-]{1,78}[a-z0-9]">
            </div>
            <div class="col-md-3">
                <label class="form-label">Contact Email</label>
                <input type="email" name="contact_email" class="form-control form-control-sm" required>
            </div>
            <div class="col-md-2">
                <label class="form-label">Timezone</label>
                <input type="text" name="timezone" class="form-control form-control-sm" value="UTC">
            </div>
            <div class="col-md-2">
                <button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Create Org</button>
            </div>
        </form>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead>
                    <tr><th>Name</th><th>Slug</th><th>Status</th><th>Timezone</th><th class="text-end">Lifecycle</th></tr>
                </thead>
                <tbody>
                <?php foreach ($allOrgs as $o): ?>
                    <tr>
                        <td class="fw-semibold"><?= $view->e($o['name']) ?></td>
                        <td class="ts-mono small"><?= $view->e($o['slug']) ?></td>
                        <td><?= $view->component('badge', ['type' => 'status', 'value' => (string) $o['status']]) ?></td>
                        <td class="small"><?= $view->e($o['timezone']) ?></td>
                        <td class="text-end">
                            <form method="post" action="/admin/platform/organizations/<?= (int) $o['id'] ?>/status" class="d-inline-flex gap-1">
                                <?= $view->csrfField() ?>
                                <select name="status" class="form-select form-select-sm ts-select-auto" aria-label="Organization status">
                                    <?php foreach (['active', 'suspended', 'archived'] as $st): ?>
                                        <option value="<?= $st ?>" <?= ($o['status'] === $st) ? 'selected' : '' ?>><?= ucfirst($st) ?></option>
                                    <?php endforeach; ?>
                                </select>
                                <button type="submit" class="btn btn-secondary btn-sm">Apply</button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
<?php endif; ?>
