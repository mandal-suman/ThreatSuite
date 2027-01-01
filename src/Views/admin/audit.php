<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $events */
/** @var int $total */
/** @var int $page */
/** @var int $limit */
/** @var array<string, string> $filters */
/** @var list<array<string, mixed>> $orgUsers */

$exportQuery = http_build_query($filters);
$actionsHtml = '<a href="/admin/audit?verify_chain=1" class="btn btn-secondary btn-sm"><i data-lucide="shield-check" width="15" height="15" aria-hidden="true"></i><span>Verify Hash Chain</span></a> ';
if ($auth->hasPermission('audit.export')) {
    $actionsHtml .= '<a href="/admin/audit/export?' . $view->e($exportQuery) . '&format=csv" class="btn btn-secondary btn-sm"><i data-lucide="download" width="15" height="15" aria-hidden="true"></i><span>Export CSV</span></a> '
        . '<a href="/admin/audit/export?' . $view->e($exportQuery) . '&format=json" class="btn btn-secondary btn-sm"><i data-lucide="download" width="15" height="15" aria-hidden="true"></i><span>Export JSON</span></a>';
}
$totalPages = max(1, (int) ceil($total / $limit));
?>
<?= $view->component('page_header', [
    'title' => 'Activity & Audit Trail',
    'subtitle' => "Tamper-evident security and operational event history for {$auth->organizationName}. Matching events: {$total}.",
    'actionsHtml' => $actionsHtml,
]) ?>

<?php if (!empty($chainResult)): ?>
    <?= $view->component('alert_banner', [
        'type' => !empty($chainResult['valid']) ? 'success' : 'danger',
        'message' => !empty($chainResult['valid'])
            ? sprintf('Audit hash-chain integrity VERIFIED (%d events checked, 0 breaks).', (int) $chainResult['checked'])
            : sprintf('Audit hash-chain verification FAILED (%d error(s) across %d events). Do not modify historical records.', count($chainResult['errors']), (int) $chainResult['checked']),
    ]) ?>
<?php endif; ?>

<?= $view->component('alert_banner', [
    'type' => 'info',
    'message' => 'Governance Notice: ThreatSuite logs authentication, authorization denials, case actions, evidence custody, and administrative changes (with secrets redacted). Viewing and exporting audit records are themselves audited.',
]) ?>

<form method="get" action="/admin/audit" class="ts-card mb-4">
    <div class="row g-2 align-items-end">
        <div class="col-md-2">
            <label for="audUser" class="form-label">Actor</label>
            <select id="audUser" name="actor_user_id" class="form-select form-select-sm">
                <option value="">All actors</option>
                <?php foreach ($orgUsers as $u): ?>
                    <option value="<?= (int) $u['id'] ?>" <?= ((string) ($filters['actor_user_id'] ?? '') === (string) $u['id']) ? 'selected' : '' ?>>
                        <?= $view->e($u['full_name']) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label for="audAction" class="form-label">Action</label>
            <input type="text" id="audAction" name="action" class="form-control form-control-sm ts-mono" value="<?= $view->e($filters['action'] ?? '') ?>" placeholder="artifact.upload">
        </div>
        <div class="col-md-2">
            <label for="audResult" class="form-label">Result</label>
            <select id="audResult" name="result" class="form-select form-select-sm">
                <option value="">All results</option>
                <?php foreach (['success', 'denied', 'failure', 'partial'] as $res): ?>
                    <option value="<?= $res ?>" <?= (($filters['result'] ?? '') === $res) ? 'selected' : '' ?>><?= ucfirst($res) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label for="audIp" class="form-label">Source IP</label>
            <input type="text" id="audIp" name="source_ip" class="form-control form-control-sm ts-mono" value="<?= $view->e($filters['source_ip'] ?? '') ?>">
        </div>
        <div class="col-md-2">
            <label for="audFrom" class="form-label">From (UTC)</label>
            <input type="date" id="audFrom" name="date_from" class="form-control form-control-sm" value="<?= $view->e($filters['date_from'] ?? '') ?>">
        </div>
        <div class="col-md-2 d-flex gap-2">
            <button type="submit" class="btn btn-primary btn-sm flex-grow-1 justify-content-center">Search</button>
            <a href="/admin/audit" class="btn btn-secondary btn-sm">Clear</a>
        </div>
    </div>
</form>

<?php if ($events === []): ?>
    <?= $view->component('empty_state', [
        'title' => 'No matching audit records',
        'message' => 'Try broadening your search filters or date window.',
        'icon' => 'clipboard-list',
    ]) ?>
<?php else: ?>
    <div class="ts-table-wrap mb-3">
        <table class="ts-table">
            <thead>
                <tr>
                    <th>Time</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Target</th>
                    <th>Result</th>
                    <th>Source IP</th>
                    <th class="text-end">Inspect</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($events as $ev): ?>
                <tr>
                    <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $ev['occurred_at'], $auth->organizationTimezone)) ?></td>
                    <td class="small">
                        <?= $view->e($ev['actor_name'] ?? 'System') ?>
                        <div class="ts-subtle ts-fs-xs"><?= $view->e($ev['actor_role_snapshot']) ?></div>
                    </td>
                    <td class="ts-mono small"><?= $view->e($ev['action']) ?></td>
                    <td class="small ts-mono"><?= $view->e(($ev['entity_type'] ?? '—') . ($ev['entity_id'] ? ':' . $ev['entity_id'] : '')) ?></td>
                    <td><?= $view->component('badge', ['type' => 'result', 'value' => (string) $ev['result']]) ?></td>
                    <td class="ts-mono small"><?= $view->e($ev['source_ip']) ?></td>
                    <td class="text-end">
                        <button type="button" class="btn btn-secondary btn-sm" data-audit-uid="<?= $view->e($ev['audit_event_uid']) ?>">Details</button>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>

    <?= $view->component('pagination', [
        'page' => $page,
        'total' => $total,
        'limit' => $limit,
        'basePath' => '/admin/audit',
        'queryParams' => $filters,
    ]) ?>
<?php endif; ?>

<div class="offcanvas offcanvas-end ts-drawer" tabindex="-1" id="tsAuditDrawer" aria-labelledby="tsAuditDrawerLabel">
    <div class="offcanvas-header border-bottom">
        <h2 class="offcanvas-title h6" id="tsAuditDrawerLabel">Audit Event Detail</h2>
        <button type="button" class="btn-close" data-bs-dismiss="offcanvas" aria-label="Close"></button>
    </div>
    <div class="offcanvas-body" id="tsAuditDrawerBody"></div>
</div>
