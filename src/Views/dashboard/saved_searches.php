<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $searches */
/** @var list<string> $scopes */
/** @var list<string> $fields */
/** @var list<string> $operators */
/** @var string|null $success */
/** @var string|null $error */
$scopeUrls = [
    'cases' => '/cases',
    'findings' => '/findings',
    'iocs' => '/iocs',
    'correlations' => '/correlations',
    'reports' => '/reports',
    'logsleuth' => '/logsleuth',
    'artifacts' => '/cases',
];
?>
<?= $view->component('page_header', [
    'title' => 'Saved Searches & Investigation Views',
    'subtitle' => 'Versioned, allowlisted query definitions (no raw SQL). Execution always re-evaluates your current tenant and RBAC permissions.',
]) ?>

<?php if (!empty($success)): ?><?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?><?php endif; ?>
<?php if (!empty($error)): ?><?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?><?php endif; ?>

<form method="post" action="/search/saved" class="ts-card mb-4">
    <?= $view->csrfField() ?>
    <div class="ts-card-header"><h2 class="ts-card-title">Create Saved Search</h2></div>
    <div class="row g-2 align-items-end">
        <div class="col-md-3"><label class="form-label">Name</label><input type="text" name="name" class="form-control form-control-sm" required minlength="2" maxlength="120" placeholder="High severity open cases"></div>
        <div class="col-md-2"><label class="form-label">Scope</label><select name="scope_type" class="form-select form-select-sm"><?php foreach ($scopes as $sc): ?><option value="<?= $view->e($sc) ?>"><?= ucfirst($sc) ?></option><?php endforeach; ?></select></div>
        <div class="col-md-2"><label class="form-label">Visibility</label><select name="visibility" class="form-select form-select-sm"><option value="private">Private</option><option value="organization">Organization Shared</option></select></div>
        <div class="col-md-2"><label class="form-label">Field</label><select name="filter_field" class="form-select form-select-sm"><?php foreach ($fields as $f): ?><option value="<?= $view->e($f) ?>"><?= $view->e($f) ?></option><?php endforeach; ?></select></div>
        <div class="col-md-1"><label class="form-label">Op</label><select name="filter_op" class="form-select form-select-sm"><?php foreach ($operators as $op): ?><option value="<?= $view->e($op) ?>"><?= $view->e($op) ?></option><?php endforeach; ?></select></div>
        <div class="col-md-2"><label class="form-label">Value</label><input type="text" name="filter_value" class="form-control form-control-sm" required maxlength="256"></div>
        <div class="col-12 mt-2"><button type="submit" class="btn btn-primary btn-sm">Save View</button></div>
    </div>
</form>

<div class="ts-card">
    <?php if ($searches === []): ?>
        <?= $view->component('empty_state', ['title' => 'No saved searches yet', 'message' => 'Save repeatable investigation filters for quick access.', 'icon' => 'bookmark']) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead><tr><th>Name</th><th>Scope</th><th>Visibility</th><th>Filter Definition</th><th class="text-end">Actions</th></tr></thead>
                <tbody>
                <?php foreach ($searches as $s): ?>
                    <?php
                    $defs = json_decode((string) $s['query_definition_json'], true) ?: [];
                    $qs = [];
                    foreach ($defs as $d) {
                        if (is_array($d) && isset($d['field'], $d['value'])) {
                            $qs[(string) $d['field']] = (string) $d['value'];
                        }
                    }
                    $runUrl = ($scopeUrls[$s['scope_type']] ?? '/search') . ($qs !== [] ? '?' . http_build_query($qs) : '');
                    ?>
                    <tr>
                        <td class="fw-semibold small"><?= $view->e($s['name']) ?></td>
                        <td class="ts-mono small"><?= $view->e($s['scope_type']) ?></td>
                        <td class="small"><?= $view->e(ucfirst((string) $s['visibility'])) ?></td>
                        <td class="ts-mono small ts-muted"><?= $view->e($s['query_definition_json']) ?></td>
                        <td class="text-end">
                            <a href="<?= $view->e($runUrl) ?>" class="btn btn-secondary btn-sm">Run</a>
                            <?php if ((int) $s['owner_user_id'] === $auth->userId): ?>
                                <form method="post" action="/search/saved/<?= $view->e($s['search_uid']) ?>/delete" class="d-inline">
                                    <?= $view->csrfField() ?>
                                    <button type="submit" class="btn btn-outline-danger btn-sm">Delete</button>
                                </form>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>
