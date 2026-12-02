<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $events */
/** @var int $total */
/** @var int $page */
/** @var int $limit */
/** @var array<string, string> $filters */
/** @var list<string> $eventTypes */
?>
<?= $view->component('page_header', [
    'title' => 'Investigation Timeline',
    'subtitle' => "Chronological activity across all accessible cases in {$auth->organizationName} ({$total} events).",
    'actionsHtml' => '<a href="/cases" class="btn btn-secondary btn-sm">Open Cases</a>',
]) ?>

<form method="get" action="/timeline" class="ts-card mb-4">
    <div class="row g-2 align-items-end">
        <div class="col-md-5">
            <label for="tlFilterQ" class="form-label">Search Summary or Case Key</label>
            <input id="tlFilterQ" type="text" name="q" class="form-control form-control-sm ts-mono" value="<?= $view->e($filters['q'] ?? '') ?>" placeholder="TS-2026-0001, uploaded, severity...">
        </div>
        <div class="col-md-4">
            <label for="tlFilterType" class="form-label">Event Type</label>
            <select id="tlFilterType" name="event_type" class="form-select form-select-sm">
                <option value="">All event types</option>
                <?php foreach ($eventTypes as $et): ?>
                    <option value="<?= $view->e($et) ?>" <?= (($filters['event_type'] ?? '') === $et) ? 'selected' : '' ?>><?= $view->e(ucwords(str_replace('_', ' ', $et))) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-3 d-flex gap-2">
            <button type="submit" class="btn btn-primary btn-sm flex-grow-1 justify-content-center">Filter</button>
            <a href="/timeline" class="btn btn-secondary btn-sm">Clear</a>
        </div>
    </div>
</form>

<?php if ($events === []): ?>
    <?= $view->component('empty_state', [
        'title' => 'No timeline events match this filter',
        'message' => 'Case creation, evidence uploads, notes, status changes, and workbench promotions are automatically recorded here.',
        'icon' => 'activity',
    ]) ?>
<?php else: ?>
    <div class="ts-card mb-3">
        <div class="d-flex flex-column gap-2">
            <?php foreach ($events as $ev): ?>
                <div class="ts-timeline-item">
                    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-1">
                        <div class="d-flex flex-wrap align-items-center gap-2">
                            <a href="/cases/<?= (int) $ev['case_id'] ?>?tab=timeline" class="ts-mono fw-semibold small"><?= $view->e($ev['case_key']) ?></a>
                            <span class="ts-pill ts-status-neutral"><?= $view->e(ucwords(str_replace('_', ' ', (string) $ev['event_type']))) ?></span>
                            <?= $view->component('badge', ['type' => 'severity', 'value' => (string) $ev['case_severity']]) ?>
                        </div>
                        <span class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $ev['occurred_at'], $auth->organizationTimezone)) ?></span>
                    </div>
                    <div class="small"><?= $view->e($ev['summary']) ?></div>
                    <div class="small ts-muted mt-1">
                        Case: <?= $view->e($ev['case_title']) ?> · Actor: <?= $view->e($ev['actor_name'] ?? 'System') ?>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>
    </div>

    <?= $view->component('pagination', [
        'page' => $page,
        'total' => $total,
        'limit' => $limit,
        'basePath' => '/timeline',
        'queryParams' => $filters,
    ]) ?>
<?php endif; ?>
