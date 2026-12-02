<?php
/** @var \ThreatSuite\Core\View $view */
/** @var string $token */
/** @var string|null $error */
?>
<div class="ts-auth-panel">
    <div class="mb-3">
        <img src="/assets/images/ts-text-logo.png" alt="ThreatSuite" class="ts-auth-logo-img ts-logo-light mb-2">
        <img src="/assets/images/ts-text-logo-dark.png" alt="ThreatSuite" class="ts-auth-logo-img ts-logo-dark mb-2">
        <h1 class="h5 mb-1">Set New Password</h1>
        <p class="ts-muted small mb-0">Minimum 12 characters with mixed uppercase, lowercase, digits, or symbols.</p>
    </div>

    <?php if (!empty($error)): ?>
        <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
    <?php endif; ?>

    <form method="post" action="/reset-password" data-ts-submit-lock="1">
        <?= $view->csrfField() ?>
        <input type="hidden" name="token" value="<?= $view->e($token) ?>">
        <div class="mb-3">
            <label for="newPassword" class="form-label">New Password <span class="ts-subtle">(Required)</span></label>
            <input type="password" id="newPassword" name="password" class="form-control" required minlength="12" autocomplete="new-password">
        </div>
        <button type="submit" class="btn btn-primary w-100 justify-content-center">Update Password</button>
    </form>
</div>
