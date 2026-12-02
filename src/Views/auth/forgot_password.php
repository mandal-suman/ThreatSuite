<?php
/** @var \ThreatSuite\Core\View $view */
/** @var string|null $notice */
?>
<div class="ts-auth-panel">
    <div class="mb-3">
        <img src="/assets/images/ts-text-logo.png" alt="ThreatSuite" class="ts-auth-logo-img ts-logo-light mb-2">
        <img src="/assets/images/ts-text-logo-dark.png" alt="ThreatSuite" class="ts-auth-logo-img ts-logo-dark mb-2">
        <h1 class="h5 mb-1">Password Recovery</h1>
        <p class="ts-muted small mb-0">Request a single-use, time-limited password reset token.</p>
    </div>

    <?php if (!empty($notice)): ?>
        <?= $view->component('alert_banner', ['type' => 'info', 'message' => $notice]) ?>
    <?php endif; ?>

    <form method="post" action="/forgot-password" data-ts-submit-lock="1">
        <?= $view->csrfField() ?>
        <div class="mb-3">
            <label for="resetEmail" class="form-label">Email address <span class="ts-subtle">(Required)</span></label>
            <input type="email" id="resetEmail" name="email" class="form-control" required>
        </div>
        <button type="submit" class="btn btn-primary w-100 justify-content-center mb-3">Request Recovery</button>
        <div class="text-center">
            <a href="/login" class="small text-decoration-none">Back to Sign in</a>
        </div>
    </form>
</div>
