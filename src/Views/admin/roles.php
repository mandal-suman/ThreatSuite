<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $roles */
/** @var list<array<string, mixed>> $permissions */
/** @var array<int, list<string>> $rolePermissions */
/** @var string|null $success */
/** @var string|null $error */
?>
<?= $view->component('page_header', [
    'title' => 'Roles & Permission Matrix',
    'subtitle' => 'Granular RBAC permissions enforced server-side across organization and case boundaries.',
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<div class="ts-table-wrap mb-4">
    <table class="ts-table">
        <thead>
            <tr>
                <th>Permission Key</th>
                <th>Module</th>
                <?php foreach ($roles as $r): ?>
                    <th class="text-center"><?= $view->e($r['name']) ?></th>
                <?php endforeach; ?>
            </tr>
        </thead>
        <tbody>
        <?php foreach ($permissions as $p): ?>
            <tr>
                <td>
                    <span class="ts-mono fw-semibold"><?= $view->e($p['permission_key']) ?></span>
                    <div class="small ts-subtle"><?= $view->e($p['description']) ?></div>
                </td>
                <td class="small ts-muted"><?= $view->e($p['module_name']) ?></td>
                <?php foreach ($roles as $r): ?>
                    <?php $has = in_array((string) $p['permission_key'], $rolePermissions[(int) $r['id']] ?? [], true); ?>
                    <td class="text-center">
                        <?php if ($has): ?>
                            <span class="ts-pill ts-result-success">Allowed</span>
                        <?php else: ?>
                            <span class="ts-subtle small">—</span>
                        <?php endif; ?>
                    </td>
                <?php endforeach; ?>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>

<?php if ($auth->hasPermission('roles.manage')): ?>
    <form method="post" action="/admin/roles" class="ts-card" data-ts-submit-lock="1">
        <?= $view->csrfField() ?>
        <div class="ts-card-header"><h2 class="ts-card-title">Create Custom Organization Role</h2></div>
        <div class="row g-3 mb-3">
            <div class="col-md-4">
                <label for="roleName" class="form-label">Role Name <span class="ts-subtle">(Required)</span></label>
                <input type="text" id="roleName" name="name" class="form-control form-control-sm" required>
            </div>
            <div class="col-md-8">
                <label for="roleDesc" class="form-label">Description</label>
                <input type="text" id="roleDesc" name="description" class="form-control form-control-sm" placeholder="Purpose and operational scope">
            </div>
        </div>
        <div class="row g-2 mb-3">
            <?php foreach ($permissions as $p): ?>
                <div class="col-md-4 col-lg-3">
                    <div class="form-check">
                        <input class="form-check-input" type="checkbox" name="permission_ids[]" value="<?= (int) $p['id'] ?>" id="perm_<?= (int) $p['id'] ?>">
                        <label class="form-check-label small ts-mono" for="perm_<?= (int) $p['id'] ?>"><?= $view->e($p['permission_key']) ?></label>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>
        <button type="submit" class="btn btn-primary btn-sm">Create Custom Role</button>
    </form>
<?php endif; ?>
