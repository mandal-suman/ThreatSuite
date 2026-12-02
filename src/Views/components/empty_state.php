<?php
/** @var \ThreatSuite\Core\View $view */
/** @var string $title */
/** @var string $message */
/** @var string|null $icon */
/** @var string|null $ctaLabel */
/** @var string|null $ctaHref */
$icon = $icon ?? 'folder-open';
?>
<div class="ts-card text-center py-5">
    <div class="mb-2 ts-subtle">
        <i data-lucide="<?= $view->e($icon) ?>" width="24" height="24" aria-hidden="true"></i>
    </div>
    <div class="fw-semibold mb-1"><?= $view->e($title) ?></div>
    <p class="ts-muted small mb-3"><?= $view->e($message) ?></p>
    <?php if (!empty($ctaLabel) && !empty($ctaHref)): ?>
        <a href="<?= $view->e($ctaHref) ?>" class="btn btn-primary btn-sm"><?= $view->e($ctaLabel) ?></a>
    <?php endif; ?>
</div>
