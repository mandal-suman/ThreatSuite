<?php
/** @var \ThreatSuite\Core\View $view */
/** @var string $title */
/** @var string|null $subtitle */
/** @var string|null $actionsHtml */
?>
<div class="ts-page-header">
    <div>
        <h1 class="ts-page-title"><?= $view->e($title) ?></h1>
        <?php if (!empty($subtitle)): ?>
            <p class="ts-page-subtitle"><?= $view->e($subtitle) ?></p>
        <?php endif; ?>
    </div>
    <?php if (!empty($actionsHtml)): ?>
        <div class="d-flex flex-wrap gap-2 align-items-center">
            <?= $actionsHtml ?>
        </div>
    <?php endif; ?>
</div>
