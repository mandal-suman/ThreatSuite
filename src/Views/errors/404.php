<?php
/** @var \ThreatSuite\Core\View $view */
/** @var string|null $message */
?>
<div class="ts-card ts-error-panel">
    <div class="d-flex align-items-center gap-2 mb-2 ts-info">
        <i data-lucide="search" width="22" height="22" aria-hidden="true"></i>
        <h1 class="h5 mb-0">404 — Resource Not Found</h1>
    </div>
    <p class="ts-muted mb-3"><?= $view->e($message ?? 'The requested page or investigation object was not found.') ?></p>
    <a href="/dashboard" class="btn btn-secondary btn-sm">Return to SOC Dashboard</a>
</div>
