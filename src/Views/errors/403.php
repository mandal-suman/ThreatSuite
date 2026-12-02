<?php
/** @var \ThreatSuite\Core\View $view */
/** @var string|null $message */
?>
<div class="ts-card ts-error-panel">
    <div class="d-flex align-items-center gap-2 mb-2 text-warning">
        <i data-lucide="shield-alert" width="22" height="22" aria-hidden="true"></i>
        <h1 class="h5 mb-0">403 — Permission Denied</h1>
    </div>
    <p class="ts-muted mb-3"><?= $view->e($message ?? 'You do not have permission to access this resource.') ?></p>
    <a href="/dashboard" class="btn btn-secondary btn-sm">Return to SOC Dashboard</a>
</div>
