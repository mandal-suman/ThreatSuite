<?php
/** @var \ThreatSuite\Core\View $view */
/** @var int $page */
/** @var int $total */
/** @var int $limit */
/** @var string $basePath */
/** @var array<string, mixed> $queryParams */
$page = max(1, (int) ($page ?? 1));
$total = max(0, (int) ($total ?? 0));
$limit = max(1, (int) ($limit ?? 20));
$basePath = (string) ($basePath ?? '');
$queryParams = array_filter($queryParams ?? [], static fn ($v): bool => $v !== '' && $v !== null);
$totalPages = max(1, (int) ceil($total / $limit));

$buildUrl = static function (int $targetPage) use ($basePath, $queryParams): string {
    $params = $queryParams;
    $params['page'] = $targetPage;
    return $basePath . '?' . http_build_query($params);
};
?>
<?php if ($totalPages > 1): ?>
    <nav class="d-flex justify-content-between align-items-center mt-3 pt-2 border-top" aria-label="Pagination">
        <div class="small ts-muted ts-num">
            Page <?= $page ?> of <?= $totalPages ?> (<?= $total ?> records)
        </div>
        <div class="d-flex gap-1">
            <?php if ($page > 1): ?>
                <a href="<?= $view->e($buildUrl($page - 1)) ?>" class="btn btn-secondary btn-xs">Previous</a>
            <?php endif; ?>
            <?php if ($page < $totalPages): ?>
                <a href="<?= $view->e($buildUrl($page + 1)) ?>" class="btn btn-secondary btn-xs">Next</a>
            <?php endif; ?>
        </div>
    </nav>
<?php endif; ?>
