<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $notifications */
/** @var string|null $success */
?>
<?= $view->component('page_header', [
    'title' => 'Notifications',
    'subtitle' => 'Tenant- and permission-scoped alerts for assignments, integrity mismatches, dead-letter jobs, and provider events.',
]) ?>

<?php if (!empty($success)): ?><?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?><?php endif; ?>

<div class="ts-card">
    <?php if ($notifications === []): ?>
        <?= $view->component('empty_state', ['title' => 'All caught up', 'message' => 'No persisted notifications yet.', 'icon' => 'bell']) ?>
    <?php else: ?>
        <div class="list-group list-group-flush">
            <?php foreach ($notifications as $n): ?>
                <div class="list-group-item bg-transparent d-flex justify-content-between align-items-start gap-3">
                    <div>
                        <div class="d-flex align-items-center gap-2">
                            <span class="ts-pill <?= $n['severity'] === 'critical' ? 'ts-severity-high' : ($n['severity'] === 'warning' ? 'ts-status-pending' : 'ts-status-open') ?>"><?= $view->e(strtoupper((string) $n['severity'])) ?></span>
                            <span class="fw-semibold small"><?= $view->e($n['title']) ?></span>
                            <?php if (!empty($n['read_at'])): ?><span class="small ts-subtle">(Read)</span><?php endif; ?>
                        </div>
                        <div class="small ts-muted mt-1"><?= $view->e($n['message']) ?></div>
                        <div class="small ts-subtle mt-1"><?= $view->e($n['category']) ?> · <?= $view->e($view->formatTime((string) $n['created_at'], $auth->organizationTimezone)) ?></div>
                    </div>
                    <div class="d-flex gap-1 shrink-0">
                        <?php if (!empty($n['target_url'])): ?>
                            <a href="<?= $view->e($n['target_url']) ?>" class="btn btn-secondary btn-sm">Open</a>
                        <?php endif; ?>
                        <?php if (empty($n['read_at'])): ?>
                            <form method="post" action="/notifications/<?= $view->e($n['notification_uid']) ?>/read">
                                <?= $view->csrfField() ?>
                                <button type="submit" class="btn btn-outline-secondary btn-sm">Mark Read</button>
                            </form>
                        <?php endif; ?>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>
</div>
