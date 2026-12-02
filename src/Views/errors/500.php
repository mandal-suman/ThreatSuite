<?php
/** @var \ThreatSuite\Core\View $view */
/** @var string|null $message */
?>
<div class="ts-card ts-error-panel">
    <div class="d-flex align-items-center gap-2 mb-2 text-danger">
        <i data-lucide="x-circle" width="22" height="22" aria-hidden="true"></i>
        <h1 class="h5 mb-0">System Error</h1>
    </div>
    <p class="ts-muted mb-3"><?= $view->e($message ?? 'An unexpected application error occurred.') ?></p>
    <a href="/dashboard" class="btn btn-secondary btn-sm">Return to SOC Dashboard</a>
</div>
