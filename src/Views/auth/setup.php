<?php
/** @var \ThreatSuite\Core\View $view */
/** @var list<string> $timezones */
/** @var string|null $error */
/** @var array<string, string> $errors */
/** @var array<string, string> $old */
?>
<div class="ts-auth-panel is-wide">
    <div class="d-flex align-items-center gap-3 mb-2">
        <img src="/assets/images/ts-icon.png" alt="" class="ts-brand-icon-img" aria-hidden="true">
        <div>
            <h1 class="h5 mb-1">
                <img src="/assets/images/ts-text-logo.png" alt="ThreatSuite" class="ts-brand-wordmark-img ts-logo-light mb-1">
                <img src="/assets/images/ts-text-logo-dark.png" alt="ThreatSuite" class="ts-brand-wordmark-img ts-logo-dark mb-1">
                <span>First-Run Organization Setup</span>
            </h1>
            <div class="ts-subtle small">Configure the initial organization boundary and active Organization Administrator.</div>
        </div>
    </div>

    <hr class="my-3">

    <?php if (!empty($error)): ?>
        <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
    <?php endif; ?>

    <form method="post" action="/setup" data-ts-submit-lock="1" data-loading-label="Creating organization...">
        <?= $view->csrfField() ?>
        <div class="row g-3">
            <div class="col-md-6">
                <label for="orgName" class="form-label">Organization Name <span class="ts-subtle">(Required)</span></label>
                <input type="text" id="orgName" name="org_name" class="form-control" required value="<?= $view->e($old['org_name'] ?? '') ?>" placeholder="Acme Security Operations">
            </div>
            <div class="col-md-6">
                <label for="orgSlug" class="form-label">Organization Slug <span class="ts-subtle">(Required, URL-safe)</span></label>
                <input type="text" id="orgSlug" name="org_slug" class="form-control ts-mono" required pattern="[a-z0-9][a-z0-9-]{1,78}[a-z0-9]" value="<?= $view->e($old['org_slug'] ?? '') ?>" placeholder="acme-soc">
            </div>
            <div class="col-md-6">
                <label for="contactEmail" class="form-label">Organization Contact Email <span class="ts-subtle">(Required)</span></label>
                <input type="email" id="contactEmail" name="contact_email" class="form-control" required value="<?= $view->e($old['contact_email'] ?? '') ?>" placeholder="soc-admin@example.org">
            </div>
            <div class="col-md-6">
                <label for="timezone" class="form-label">Display Timezone <span class="ts-subtle">(Required; stored as UTC)</span></label>
                <select id="timezone" name="timezone" class="form-select" required>
                    <?php foreach ($timezones as $tz): ?>
                        <option value="<?= $view->e($tz) ?>" <?= (($old['timezone'] ?? 'UTC') === $tz) ? 'selected' : '' ?>><?= $view->e($tz) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>

            <div class="col-12"><hr class="my-1"></div>

            <div class="col-md-6">
                <label for="adminName" class="form-label">Initial Administrator Name <span class="ts-subtle">(Required)</span></label>
                <input type="text" id="adminName" name="admin_name" class="form-control" required value="<?= $view->e($old['admin_name'] ?? '') ?>">
            </div>
            <div class="col-md-6">
                <label for="adminEmail" class="form-label">Administrator Login Email <span class="ts-subtle">(Required)</span></label>
                <input type="email" id="adminEmail" name="admin_email" class="form-control" required value="<?= $view->e($old['admin_email'] ?? '') ?>">
            </div>
            <div class="col-12">
                <label for="adminPassword" class="form-label">Administrator Password <span class="ts-subtle">(Required, min 12 chars, mixed classes)</span></label>
                <input type="password" id="adminPassword" name="admin_password" class="form-control" required minlength="12" autocomplete="new-password">
            </div>
        </div>

        <div class="mt-4">
            <button type="submit" class="btn btn-primary w-100 justify-content-center">Complete Setup &amp; Initialize Tenant</button>
        </div>
    </form>
</div>
