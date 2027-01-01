<?php
/** @var \ThreatSuite\Core\View $view */
/** @var list<array<string, mixed>> $findings */
/** @var array<string, mixed> $filters */
?>
<?= $view->component('page_header', [
    'title' => 'Unified Findings',
    'subtitle' => 'Normalized findings across EnvelopeX, LogSleuth, URLScope, DNSScope, IOCVault, correlations, and external providers. Severity and confidence are kept strictly separate.',
]) ?>

<form method="get" action="/findings" class="ts-card mb-3">
    <div class="row g-2 align-items-end">
        <div class="col-md-3">
            <label class="form-label">Search</label>
            <input type="text" name="q" class="form-control form-control-sm" value="<?= $view->e((string) ($filters['q'] ?? '')) ?>" placeholder="Title, type, or value">
        </div>
        <div class="col-md-2">
            <label class="form-label">Source Module</label>
            <select name="source_module" class="form-select form-select-sm">
                <option value="">All</option>
                <?php foreach (['envelopex', 'logsleuth', 'iocvault', 'urlscope', 'dnsscope', 'correlation', 'provider', 'analyst'] as $m): ?>
                    <option value="<?= $m ?>" <?= (($filters['source_module'] ?? '') === $m) ? 'selected' : '' ?>><?= ucfirst($m) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label class="form-label">Source Kind</label>
            <select name="source_kind" class="form-select form-select-sm">
                <option value="">All</option>
                <?php foreach (['parser', 'rule', 'heuristic', 'provider', 'correlation', 'analyst'] as $k): ?>
                    <option value="<?= $k ?>" <?= (($filters['source_kind'] ?? '') === $k) ? 'selected' : '' ?>><?= ucfirst($k) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label class="form-label">Severity</label>
            <select name="severity" class="form-select form-select-sm">
                <option value="">All</option>
                <?php foreach (['critical', 'high', 'medium', 'low', 'informational'] as $s): ?>
                    <option value="<?= $s ?>" <?= (($filters['severity'] ?? '') === $s) ? 'selected' : '' ?>><?= ucfirst($s) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label class="form-label">Disposition</label>
            <select name="disposition" class="form-select form-select-sm">
                <option value="">All</option>
                <?php foreach (['unreviewed', 'needs_review', 'relevant', 'expected_benign', 'false_positive'] as $d): ?>
                    <option value="<?= $d ?>" <?= (($filters['disposition'] ?? '') === $d) ? 'selected' : '' ?>><?= ucwords(str_replace('_', ' ', $d)) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-1">
            <button type="submit" class="btn btn-primary btn-sm w-100">Filter</button>
        </div>
    </div>
</form>

<div class="ts-card">
    <?php if ($findings === []): ?>
        <?= $view->component('empty_state', ['title' => 'No findings matched', 'message' => 'Run an analysis in EnvelopeX, LogSleuth, URLScope, or DNSScope to generate provenance-backed findings.']) ?>
    <?php else: ?>
        <div class="table-responsive">
            <table class="table table-sm ts-table align-middle mb-0">
                <thead>
                    <tr>
                        <th>Finding</th>
                        <th>Module / Kind</th>
                        <th>Severity</th>
                        <th>Confidence</th>
                        <th>Case</th>
                        <th>Disposition</th>
                        <th>Created (UTC)</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($findings as $f): ?>
                        <tr>
                            <td>
                                <a href="/findings/<?= $view->e($f['finding_uid']) ?>" class="fw-semibold"><?= $view->e($f['title']) ?></a>
                                <div class="small ts-subtle ts-mono"><?= $view->e($f['finding_type']) ?></div>
                            </td>
                            <td class="small">
                                <?= $view->e($f['source_module']) ?> · <span class="ts-subtle"><?= $view->e($f['source_kind']) ?></span>
                                <?php if (!empty($f['rule_id'])): ?>
                                    <div class="ts-mono ts-subtle"><?= $view->e($f['rule_id']) ?>@<?= $view->e($f['rule_version'] ?? '1.0') ?></div>
                                <?php endif; ?>
                            </td>
                            <td><span class="ts-pill ts-severity-<?= $view->e($f['severity']) ?>"><?= $view->e(ucfirst($f['severity'])) ?></span></td>
                            <td class="ts-num"><?= $f['confidence'] !== null ? ((int) $f['confidence'] . '%') : '—' ?></td>
                            <td class="small">
                                <?php if (!empty($f['case_id'])): ?>
                                    <a href="/cases/<?= (int) $f['case_id'] ?>"><?= $view->e($f['case_key'] ?? ('Case #' . $f['case_id'])) ?></a>
                                <?php else: ?>
                                    <span class="ts-subtle">Unlinked</span>
                                <?php endif; ?>
                            </td>
                            <td class="small"><?= $view->e(ucwords(str_replace('_', ' ', (string) $f['current_disposition']))) ?></td>
                            <td class="small ts-subtle ts-mono"><?= $view->e($f['created_at']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>
