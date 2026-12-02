<?php
/** @var \ThreatSuite\Core\View $view */
/** @var string|null $error */
/** @var string|null $success */
/** @var string|null $oldEmail */
?>
<div class="ts-auth-panel">
    <div class="mb-2">
        <h1 class="m-0 mb-2">
            <img src="/assets/images/ts-text-logo.png" alt="ThreatSuite" class="ts-auth-logo-img ts-logo-light">
            <img src="/assets/images/ts-text-logo-dark.png" alt="ThreatSuite" class="ts-auth-logo-img ts-logo-dark">
        </h1>
        <div class="ts-subtle small">Unified Security Investigation &amp; Intelligence Platform</div>
    </div>

    <hr class="my-3">

    <?php if (!empty($error)): ?>
        <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
    <?php endif; ?>
    <?php if (!empty($success)): ?>
        <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
    <?php endif; ?>

    <form method="post" action="/login" data-ts-submit-lock="1" data-loading-label="Signing in...">
        <?= $view->csrfField() ?>
        <div class="mb-3">
            <label for="loginEmail" class="form-label">Email address <span class="ts-subtle">(Required)</span></label>
            <input type="email" id="loginEmail" name="email" class="form-control" required autocomplete="username" value="<?= $view->e($oldEmail ?? '') ?>">
        </div>

        <div class="mb-3">
            <label for="loginPassword" class="form-label">Password <span class="ts-subtle">(Required)</span></label>
            <div class="input-group">
                <input type="password" id="loginPassword" name="password" class="form-control" required autocomplete="current-password">
                <button type="button" class="btn btn-secondary" data-toggle-password="loginPassword" aria-label="Toggle password visibility" aria-pressed="false">
                    <i data-lucide="eye" width="16" height="16" aria-hidden="true"></i>
                </button>
            </div>
        </div>

        <button type="submit" class="btn btn-primary w-100 justify-content-center mb-3">
            <i data-lucide="lock" width="16" height="16" aria-hidden="true"></i>
            <span>Sign in</span>
        </button>

        <div class="text-center">
            <a href="/forgot-password" class="small text-decoration-none">Forgot password?</a>
        </div>
    </form>
</div>
