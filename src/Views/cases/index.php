<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $cases */
/** @var int $total */
/** @var int $page */
/** @var int $limit */
/** @var array<string, string> $filters */
/** @var list<array<string, mixed>> $analysts */
/** @var string|null $success */
/** @var string|null $error */

$actionsHtml = $auth->hasPermission('cases.create')
    ? '<a href="/cases/new" class="btn btn-primary btn-sm"><i data-lucide="plus" width="16" height="16" aria-hidden="true"></i><span>Create Case</span></a>'
    : '';
$totalPages = max(1, (int) ceil($total / $limit));
?>
<?= $view->component('page_header', [
    'title' => 'Cases & Evidence',
    'subtitle' => "Investigation containers scoped to {$auth->organizationName}. Total matching: {$total}.",
    'actionsHtml' => $actionsHtml,
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<form method="get" action="/cases" class="ts-card mb-4">
    <div class="row g-2 align-items-end">
        <div class="col-md-4">
            <label for="caseSearchQ" class="form-label">Search Key / Title</label>
            <input type="text" id="caseSearchQ" name="q" class="form-control form-control-sm" value="<?= $view->e($filters['q'] ?? '') ?>" placeholder="TS-2026-0001 or keyword...">
        </div>
        <div class="col-md-2">
            <label for="caseFilterStatus" class="form-label">Status</label>
            <select id="caseFilterStatus" name="status" class="form-select form-select-sm">
                <option value="">All statuses</option>
                <?php foreach (['open', 'investigating', 'pending', 'closed'] as $st): ?>
                    <option value="<?= $st ?>" <?= (($filters['status'] ?? '') === $st) ? 'selected' : '' ?>><?= ucfirst($st) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label for="caseFilterSev" class="form-label">Severity</label>
            <select id="caseFilterSev" name="severity" class="form-select form-select-sm">
                <option value="">All severities</option>
                <?php foreach (['critical', 'high', 'medium', 'low', 'informational'] as $sv): ?>
                    <option value="<?= $sv ?>" <?= (($filters['severity'] ?? '') === $sv) ? 'selected' : '' ?>><?= ucfirst($sv) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label for="caseFilterLead" class="form-label">Lead Analyst</label>
            <select id="caseFilterLead" name="lead_analyst_id" class="form-select form-select-sm">
                <option value="">Any lead</option>
                <?php foreach ($analysts as $an): ?>
                    <option value="<?= (int) $an['id'] ?>" <?= ((string) ($filters['lead_analyst_id'] ?? '') === (string) $an['id']) ? 'selected' : '' ?>>
                        <?= $view->e($an['full_name']) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2 d-flex gap-2">
            <button type="submit" class="btn btn-primary btn-sm flex-grow-1 justify-content-center">Filter</button>
            <a href="/cases" class="btn btn-secondary btn-sm">Clear</a>
        </div>
    </div>
</form>

<?php if ($cases === []): ?>
    <?= $view->component('empty_state', [
        'title' => 'No matching cases found',
        'message' => 'Adjust your search filters or create a new investigation case.',
        'ctaLabel' => $auth->hasPermission('cases.create') ? 'Create Case' : null,
        'ctaHref' => $auth->hasPermission('cases.create') ? '/cases/new' : null,
    ]) ?>
<?php else: ?>
    <div class="ts-table-wrap mb-3">
        <table class="ts-table">
            <thead>
                <tr>
                    <th>Case Key &amp; Title</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Access</th>
                    <th>Lead Analyst</th>
                    <th class="text-end">Artifacts</th>
                    <th>Updated</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($cases as $c): ?>
                <tr>
                    <td>
                        <a href="/cases/<?= (int) $c['id'] ?>" class="text-decoration-none fw-semibold ts-mono"><?= $view->e($c['case_key']) ?></a>
                        <div class="small"><?= $view->e($c['title']) ?></div>
                    </td>
                    <td><?= $view->component('badge', ['type' => 'severity', 'value' => (string) $c['severity']]) ?></td>
                    <td><?= $view->component('badge', ['type' => 'status', 'value' => (string) $c['status']]) ?></td>
                    <td class="small ts-muted"><?= $view->e(ucfirst((string) $c['access_policy'])) ?></td>
                    <td class="small"><?= $view->e($c['lead_analyst_name'] ?? 'Unassigned') ?></td>
                    <td class="text-end ts-num"><?= (int) $c['artifact_count'] ?></td>
                    <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $c['updated_at'], $auth->organizationTimezone)) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>

    <?= $view->component('pagination', [
        'page' => $page,
        'total' => $total,
        'limit' => $limit,
        'basePath' => '/cases',
        'queryParams' => $filters,
    ]) ?>
<?php endif; ?>
