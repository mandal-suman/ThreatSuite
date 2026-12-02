<?php
/** @var \ThreatSuite\Core\View $view */
/** @var string $label */
/** @var int|string $value */
/** @var string $scope */
/** @var string $href */
/** @var string $icon */
?>
<a href="<?= $view->e($href) ?>" class="ts-kpi-card">
    <div class="ts-kpi-label">
        <span><?= $view->e($label) ?></span>
        <i data-lucide="<?= $view->e($icon) ?>" width="15" height="15" aria-hidden="true"></i>
    </div>
    <div class="ts-kpi-value"><?= $view->e((string) $value) ?></div>
    <div class="ts-subtle small"><?= $view->e($scope) ?></div>
</a>
