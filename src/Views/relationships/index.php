<?php
/** @var \ThreatSuite\Core\View $view */
/** @var list<array<string, mixed>> $edges */
/** @var list<array<string, string>> $nodes */
/** @var array<string, mixed> $filters */
?>
<?= $view->component('page_header', [
    'title' => 'Relationship Explorer',
    'subtitle' => 'Evidence-backed one-hop entity relationships. A shared indicator is a relationship, not proof of common ownership or campaign attribution.',
]) ?>

<form method="get" action="/relationships" class="ts-card mb-3">
    <div class="row g-2 align-items-end">
        <div class="col-md-3">
            <label class="form-label">Entity Type</label>
            <input type="text" name="entity_type" class="form-control form-control-sm" value="<?= $view->e((string) ($filters['entity_type'] ?? '')) ?>" placeholder="case, ioc, artifact, domain...">
        </div>
        <div class="col-md-4">
            <label class="form-label">Entity ID / Value</label>
            <input type="text" name="entity_id" class="form-control form-control-sm ts-mono" value="<?= $view->e((string) ($filters['entity_id'] ?? '')) ?>" placeholder="Exact identifier">
        </div>
        <div class="col-md-3">
            <label class="form-label">Case ID</label>
            <input type="number" name="case_id" class="form-control form-control-sm" value="<?= $view->e((string) ($filters['case_id'] ?? '')) ?>" placeholder="Optional case scope">
        </div>
        <div class="col-md-2">
            <button type="submit" class="btn btn-primary btn-sm w-100">Expand 1 Hop</button>
        </div>
    </div>
</form>

<div class="ts-card">
    <div class="ts-card-header">
        <h2 class="ts-card-title">Evidence-Backed Edges (<?= count($edges) ?> edges · <?= count($nodes) ?> nodes)</h2>
    </div>
    <?php if ($edges === []): ?>
        <?= $view->component('empty_state', ['title' => 'No relationships recorded', 'message' => 'Relationships are created as evidence, IOC sightings, correlations, and findings link entities inside your organization.']) ?>
    <?php else: ?>
        <div class="table-responsive">
            <table class="table table-sm ts-table align-middle mb-0" aria-label="Entity relationships table">
                <thead>
                    <tr>
                        <th>Source</th>
                        <th>Relationship</th>
                        <th>Target</th>
                        <th>Origin Module</th>
                        <th>Explanation &amp; Limitations</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($edges as $e): ?>
                        <tr>
                            <td class="small">
                                <a href="/relationships?entity_type=<?= $view->e(rawurlencode((string) $e['source_type'])) ?>&amp;entity_id=<?= $view->e(rawurlencode((string) $e['source_id'])) ?>">
                                    <span class="ts-subtle"><?= $view->e($e['source_type']) ?>:</span> <code class="ts-mono"><?= $view->e($e['source_id']) ?></code>
                                </a>
                            </td>
                            <td><span class="ts-pill ts-status-investigating"><?= $view->e($e['relationship_type']) ?></span></td>
                            <td class="small">
                                <a href="/relationships?entity_type=<?= $view->e(rawurlencode((string) $e['target_type'])) ?>&amp;entity_id=<?= $view->e(rawurlencode((string) $e['target_id'])) ?>">
                                    <span class="ts-subtle"><?= $view->e($e['target_type']) ?>:</span> <code class="ts-mono"><?= $view->e($e['target_id']) ?></code>
                                </a>
                            </td>
                            <td class="small"><?= $view->e($e['origin_module']) ?></td>
                            <td class="small">
                                <div><?= $view->e($e['explanation']) ?></div>
                                <?php if (!empty($e['limitations'])): ?>
                                    <div class="ts-subtle"><?= $view->e($e['limitations']) ?></div>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>
