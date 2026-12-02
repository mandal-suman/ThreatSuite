<?php
/** @var \ThreatSuite\Core\View $view */
/** @var string $type 'success'|'danger'|'warning'|'info' */
/** @var string $message */
$type = $type ?? 'info';
$icon = match ($type) {
    'success' => 'check-circle-2',
    'danger' => 'x-circle',
    'warning' => 'triangle-alert',
    default => 'shield-alert',
};
?>
<div class="ts-alert ts-alert-<?= $view->e($type) ?> mb-3" role="alert">
    <i data-lucide="<?= $view->e($icon) ?>" width="18" height="18" class="flex-shrink-0 mt-1" aria-hidden="true"></i>
    <div><?= $view->e($message) ?></div>
</div>
