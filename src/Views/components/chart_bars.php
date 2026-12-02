<?php
/** @var \ThreatSuite\Core\View $view */
/** @var list<array{label: string, count: int, colorClass: string}> $bars */
/** @var int $totalCount */
$bars = $bars ?? [];
$totalCount = max(1, (int) ($totalCount ?? array_sum(array_column($bars, 'count'))));
?>
<div class="d-flex flex-column gap-2">
    <?php foreach ($bars as $bar): ?>
        <?php
        $count = (int) ($bar['count'] ?? 0);
        $pct = $count > 0 ? max(3, min(100, (int) round(($count / $totalCount) * 100))) : 0;
        $colorClass = (string) ($bar['colorClass'] ?? 'ts-chart-c2');
        ?>
        <div>
            <div class="d-flex justify-content-between align-items-center small mb-1">
                <span class="d-inline-flex align-items-center gap-2">
                    <span class="ts-chart-dot <?= $view->e($colorClass) ?>" aria-hidden="true"></span>
                    <span><?= $view->e((string) $bar['label']) ?></span>
                </span>
                <span class="ts-num fw-semibold"><?= $count ?></span>
            </div>
            <svg class="ts-bar-svg" viewBox="0 0 100 8" preserveAspectRatio="none" role="img" aria-label="<?= $view->e((string) $bar['label']) ?>: <?= $count ?>">
                <rect class="ts-bar-track" x="0" y="0" width="100" height="8" rx="1"></rect>
                <?php if ($pct > 0): ?>
                    <rect class="<?= $view->e($colorClass) ?>" x="0" y="0" width="<?= $pct ?>" height="8" rx="1"></rect>
                <?php endif; ?>
            </svg>
        </div>
    <?php endforeach; ?>
</div>
