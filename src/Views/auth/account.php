<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $activeSessions */
/** @var list<array<string, mixed>> $ownActivity */
/** @var string|null $success */
/** @var string|null $error */
?>
<?= $view->component('page_header', [
    'title' => 'Account & Session Security',
    'subtitle' => 'Manage active sessions and review your recent operational activity.',
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<div class="row g-4">
    <div class="col-lg-5">
        <div class="ts-card mb-4">
            <div class="ts-card-header">
                <h2 class="ts-card-title">Identity &amp; Active Context</h2>
            </div>
            <dl class="row g-2 mb-0 small">
                <dt class="col-4 ts-subtle">Full Name</dt>
                <dd class="col-8 mb-1"><?= $view->e($auth->fullName) ?></dd>
                <dt class="col-4 ts-subtle">Email</dt>
                <dd class="col-8 ts-mono mb-1"><?= $view->e($auth->email) ?></dd>
                <dt class="col-4 ts-subtle">Organization</dt>
                <dd class="col-8 mb-1"><?= $view->e($auth->organizationName) ?></dd>
                <dt class="col-4 ts-subtle">Assigned Roles</dt>
                <dd class="col-8 mb-1"><?= $view->e(implode(', ', $auth->roleNames)) ?></dd>
                <dt class="col-4 ts-subtle">Session Ref</dt>
                <dd class="col-8 ts-mono mb-0"><?= $view->e($auth->sessionRef) ?></dd>
            </dl>
        </div>
    </div>

    <div class="col-lg-7">
        <div class="ts-card mb-4">
            <div class="ts-card-header">
                <h2 class="ts-card-title">Active Sessions (<?= count($activeSessions) ?>)</h2>
            </div>
            <div class="ts-table-wrap">
                <table class="ts-table">
                    <thead>
                        <tr>
                            <th>Session Ref</th>
                            <th>Source IP</th>
                            <th>Last Seen</th>
                            <th class="text-end">Action</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php foreach ($activeSessions as $sess): ?>
                        <tr>
                            <td class="ts-mono">
                                <?= $view->e($sess['session_ref']) ?>
                                <?php if ((int) $sess['is_current'] === 1): ?>
                                    <span class="ts-pill ts-status-open ms-1">Current</span>
                                <?php endif; ?>
                            </td>
                            <td class="ts-mono"><?= $view->e($sess['ip_address']) ?></td>
                            <td class="ts-num small"><?= $view->e($view->formatTime((string) $sess['last_seen_at'], $auth->organizationTimezone)) ?></td>
                            <td class="text-end">
                                <?php if ((int) $sess['is_current'] !== 1): ?>
                                    <form method="post" action="/account/sessions/<?= (int) $sess['id'] ?>/revoke" class="d-inline">
                                        <?= $view->csrfField() ?>
                                        <button type="submit" class="btn btn-outline-danger btn-sm">Revoke</button>
                                    </form>
                                <?php else: ?>
                                    <span class="ts-subtle small">Active</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>

        <div class="ts-card">
            <div class="ts-card-header">
                <h2 class="ts-card-title">My Recent Activity</h2>
            </div>
            <?php if ($ownActivity === []): ?>
                <p class="ts-muted small mb-0">No recorded activity in this organization yet.</p>
            <?php else: ?>
                <div class="ts-table-wrap">
                    <table class="ts-table">
                        <thead>
                            <tr>
                                <th>Time</th>
                                <th>Action</th>
                                <th>Target</th>
                                <th>Result</th>
                            </tr>
                        </thead>
                        <tbody>
                        <?php foreach ($ownActivity as $ev): ?>
                            <tr>
                                <td class="ts-num small"><?= $view->e($view->formatTime((string) $ev['occurred_at'], $auth->organizationTimezone)) ?></td>
                                <td class="ts-mono"><?= $view->e($ev['action']) ?></td>
                                <td class="small"><?= $view->e(($ev['entity_type'] ?? '—') . ' ' . ($ev['entity_id'] ?? '')) ?></td>
                                <td><?= $view->component('badge', ['type' => 'result', 'value' => (string) $ev['result']]) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>
