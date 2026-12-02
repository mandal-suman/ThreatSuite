<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $members */
/** @var list<array<string, mixed>> $roles */
/** @var string|null $inviteNotice */
/** @var string|null $success */
/** @var string|null $error */
?>
<?= $view->component('page_header', [
    'title' => 'Users & Roles',
    'subtitle' => "Manage organization memberships, role assignments, and deprovisioning for {$auth->organizationName}.",
    'actionsHtml' => $auth->hasPermission('roles.read')
        ? '<a href="/admin/roles" class="btn btn-secondary btn-sm"><i data-lucide="key-round" width="15" height="15" aria-hidden="true"></i><span>Permission Matrix</span></a>'
        : '',
]) ?>

<?php if (!empty($inviteNotice)): ?>
    <?= $view->component('alert_banner', ['type' => 'info', 'message' => $inviteNotice]) ?>
<?php endif; ?>
<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<?php if ($auth->hasPermission('users.invite')): ?>
    <form method="post" action="/admin/users/invite" class="ts-card mb-4" data-ts-submit-lock="1">
        <?= $view->csrfField() ?>
        <div class="ts-card-header"><h2 class="ts-card-title">Invite User to Organization</h2></div>
        <div class="row g-3 align-items-end">
            <div class="col-md-3">
                <label for="invName" class="form-label">Full Name <span class="ts-subtle">(Required)</span></label>
                <input type="text" id="invName" name="full_name" class="form-control form-control-sm" required>
            </div>
            <div class="col-md-3">
                <label for="invEmail" class="form-label">Email Address <span class="ts-subtle">(Required)</span></label>
                <input type="email" id="invEmail" name="email" class="form-control form-control-sm" required>
            </div>
            <div class="col-md-4">
                <label for="invRole" class="form-label">Initial Role <span class="ts-subtle">(Required)</span></label>
                <select id="invRole" name="role_ids[]" class="form-select form-select-sm" required>
                    <?php foreach ($roles as $r): ?>
                        <option value="<?= (int) $r['id'] ?>" <?= ($r['role_key'] === 'analyst') ? 'selected' : '' ?>><?= $view->e($r['name']) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-2">
                <button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Send Invite</button>
            </div>
        </div>
    </form>
<?php endif; ?>

<div class="ts-table-wrap">
    <table class="ts-table">
        <thead>
            <tr>
                <th>User</th>
                <th>Status</th>
                <th>Roles</th>
                <th>Last Login</th>
                <th class="text-end">Actions</th>
            </tr>
        </thead>
        <tbody>
        <?php foreach ($members as $m): ?>
            <?php $assignedIds = array_filter(array_map('intval', explode(',', (string) ($m['role_ids'] ?? '')))); ?>
            <tr>
                <td>
                    <div class="fw-semibold"><?= $view->e($m['full_name']) ?></div>
                    <div class="small ts-mono ts-subtle"><?= $view->e($m['email']) ?></div>
                </td>
                <td><?= $view->component('badge', ['type' => 'status', 'value' => (string) $m['membership_status']]) ?></td>
                <td class="small"><?= $view->e($m['role_names'] ?: 'None') ?></td>
                <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime($m['last_login_at'], $auth->organizationTimezone)) ?></td>
                <td class="text-end">
                    <div class="d-inline-flex flex-wrap gap-2 justify-content-end align-items-center">
                        <?php if ($auth->hasPermission('roles.assign')): ?>
                            <form method="post" action="/admin/users/<?= (int) $m['id'] ?>/roles" class="d-inline-flex gap-1">
                                <?= $view->csrfField() ?>
                                <select name="role_ids[]" class="form-select form-select-sm ts-select-auto" aria-label="Role for <?= $view->e($m['full_name']) ?>">
                                    <?php foreach ($roles as $r): ?>
                                        <option value="<?= (int) $r['id'] ?>" <?= in_array((int) $r['id'], $assignedIds, true) ? 'selected' : '' ?>>
                                            <?= $view->e($r['name']) ?>
                                        </option>
                                    <?php endforeach; ?>
                                </select>
                                <button type="submit" class="btn btn-secondary btn-sm">Set Role</button>
                            </form>
                        <?php endif; ?>

                        <?php if ($m['membership_status'] === 'active' && $auth->hasPermission('users.disable')): ?>
                            <form method="post" action="/admin/users/<?= (int) $m['id'] ?>/disable" class="d-inline">
                                <?= $view->csrfField() ?>
                                <button type="submit" class="btn btn-outline-danger btn-sm">Disable</button>
                            </form>
                        <?php elseif ($m['membership_status'] === 'disabled' && $auth->hasPermission('users.update')): ?>
                            <form method="post" action="/admin/users/<?= (int) $m['id'] ?>/enable" class="d-inline">
                                <?= $view->csrfField() ?>
                                <button type="submit" class="btn btn-secondary btn-sm">Enable</button>
                            </form>
                        <?php endif; ?>
                    </div>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>
