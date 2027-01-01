<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $iocs */
/** @var int $total */
/** @var int $page */
/** @var int $limit */
/** @var array<string, string> $filters */
/** @var list<array<string, mixed>> $cases */
/** @var string|null $success */
/** @var string|null $error */

$actionsHtml = '<a href="/iocs/cve" class="btn btn-secondary btn-sm"><i data-lucide="shield-alert" width="15" height="15" aria-hidden="true"></i><span>CVE Context</span></a> '
    . '<a href="/iocs/watchlists" class="btn btn-secondary btn-sm"><i data-lucide="eye" width="15" height="15" aria-hidden="true"></i><span>Watchlists &amp; Allowlists</span></a> ';
if ($auth->hasPermission('iocs.create')) {
    $actionsHtml .= '<a href="/iocs/import" class="btn btn-secondary btn-sm"><i data-lucide="upload" width="15" height="15" aria-hidden="true"></i><span>Import CSV/JSON/STIX</span></a> ';
}
if ($auth->hasPermission('iocs.export')) {
    $qStr = http_build_query($filters);
    $actionsHtml .= '<a href="/iocs/export?' . $view->e($qStr) . '&format=csv" class="btn btn-secondary btn-sm"><i data-lucide="download" width="15" height="15" aria-hidden="true"></i><span>Export CSV</span></a> '
        . '<a href="/iocs/export?' . $view->e($qStr) . '&format=json" class="btn btn-secondary btn-sm"><i data-lucide="download" width="15" height="15" aria-hidden="true"></i><span>Export JSON</span></a> '
        . '<a href="/iocs/export?' . $view->e($qStr) . '&format=stix21" class="btn btn-secondary btn-sm"><i data-lucide="share-2" width="15" height="15" aria-hidden="true"></i><span>Export STIX 2.1</span></a>';
}
$totalPages = max(1, (int) ceil($total / $limit));
?>
<?= $view->component('page_header', [
    'title' => 'IOCVault — Threat Intelligence Repository',
    'subtitle' => "Normalized, deduplicated indicators scoped to {$auth->organizationName}. Matching records: {$total}.",
    'actionsHtml' => $actionsHtml,
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<?php if ($auth->hasPermission('iocs.create')): ?>
    <form method="post" action="/iocs" class="ts-card mb-4" data-ts-submit-lock="1">
        <?= $view->csrfField() ?>
        <div class="ts-card-header"><h2 class="ts-card-title">Add or Update Canonical Indicator</h2></div>
        <div class="row g-2 align-items-end">
            <div class="col-md-2">
                <label for="iocType" class="form-label">Type <span class="ts-subtle">(Required)</span></label>
                <select id="iocType" name="indicator_type" class="form-select form-select-sm" required>
                    <?php foreach (['ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256'] as $t): ?>
                        <option value="<?= $t ?>"><?= strtoupper($t) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-3">
                <label for="iocVal" class="form-label">Indicator Value <span class="ts-subtle">(Required)</span></label>
                <input type="text" id="iocVal" name="value" class="form-control form-control-sm ts-mono" required placeholder="203.0.113.42 or evil.example">
            </div>
            <div class="col-md-2">
                <label for="iocThreat" class="form-label">Threat Level</label>
                <select id="iocThreat" name="threat_level" class="form-select form-select-sm">
                    <?php foreach (['info', 'low', 'medium', 'high', 'critical'] as $lv): ?>
                        <option value="<?= $lv ?>" <?= $lv === 'medium' ? 'selected' : '' ?>><?= ucfirst($lv) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-1">
                <label for="iocConf" class="form-label">Conf</label>
                <input type="number" id="iocConf" name="confidence" class="form-control form-control-sm" min="0" max="100" value="60">
            </div>
            <div class="col-md-2">
                <label for="iocTlp" class="form-label">TLP</label>
                <select id="iocTlp" name="tlp" class="form-select form-select-sm">
                    <?php foreach (['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'] as $tlp): ?>
                        <option value="<?= $tlp ?>" <?= $tlp === 'TLP:AMBER' ? 'selected' : '' ?>><?= $tlp ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-2">
                <button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Add IOC</button>
            </div>
            <div class="col-md-4">
                <label for="iocCase" class="form-label">Link to Case (Optional)</label>
                <select id="iocCase" name="case_id" class="form-select form-select-sm">
                    <option value="">No case link</option>
                    <?php foreach ($cases as $c): ?>
                        <option value="<?= (int) $c['id'] ?>"><?= $view->e($c['case_key']) ?> — <?= $view->e($c['title']) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-4">
                <label for="iocTags" class="form-label">Tags (Comma-separated)</label>
                <input type="text" id="iocTags" name="tags" class="form-control form-control-sm" placeholder="phishing, credential-harvest">
            </div>
            <div class="col-md-4">
                <label for="iocSource" class="form-label">Source Provider / Reference</label>
                <input type="text" id="iocSource" name="source_provider" class="form-control form-control-sm" value="local_analyst">
            </div>
        </div>
    </form>
<?php endif; ?>

<form method="get" action="/iocs" class="ts-card mb-4">
    <div class="row g-2 align-items-end">
        <div class="col-md-3">
            <label for="filterQ" class="form-label">Search Value / Source</label>
            <input type="text" id="filterQ" name="q" class="form-control form-control-sm ts-mono" value="<?= $view->e($filters['q'] ?? '') ?>" placeholder="IP, domain, URL, hash...">
        </div>
        <div class="col-md-2">
            <label for="filterType" class="form-label">Type</label>
            <select id="filterType" name="indicator_type" class="form-select form-select-sm">
                <option value="">All types</option>
                <?php foreach (['ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256'] as $t): ?>
                    <option value="<?= $t ?>" <?= (($filters['indicator_type'] ?? '') === $t) ? 'selected' : '' ?>><?= strtoupper($t) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label for="filterThreat" class="form-label">Threat Level</label>
            <select id="filterThreat" name="threat_level" class="form-select form-select-sm">
                <option value="">All levels</option>
                <?php foreach (['critical', 'high', 'medium', 'low', 'info'] as $lv): ?>
                    <option value="<?= $lv ?>" <?= (($filters['threat_level'] ?? '') === $lv) ? 'selected' : '' ?>><?= ucfirst($lv) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label for="filterDisp" class="form-label">Disposition</label>
            <select id="filterDisp" name="disposition" class="form-select form-select-sm">
                <option value="">All dispositions</option>
                <?php foreach (['active', 'false_positive', 'allowlisted', 'expired', 'revoked'] as $dp): ?>
                    <option value="<?= $dp ?>" <?= (($filters['disposition'] ?? '') === $dp) ? 'selected' : '' ?>><?= ucwords(str_replace('_', ' ', $dp)) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-1">
            <label for="filterConf" class="form-label">Conf &ge;</label>
            <input type="number" id="filterConf" name="confidence_min" class="form-control form-control-sm" min="0" max="100" value="<?= $view->e($filters['confidence_min'] ?? '') ?>">
        </div>
        <div class="col-md-2 d-flex gap-2">
            <button type="submit" class="btn btn-primary btn-sm flex-grow-1 justify-content-center">Search</button>
            <a href="/iocs" class="btn btn-secondary btn-sm">Clear</a>
        </div>
    </div>
</form>

<?php if ($iocs === []): ?>
    <?= $view->component('empty_state', [
        'title' => 'No indicators match the current query',
        'message' => 'Add an indicator manually, import a CSV/JSON batch, or promote indicators from EnvelopeX / LogSleuth.',
        'icon' => 'database',
    ]) ?>
<?php else: ?>
    <div class="ts-table-wrap mb-3">
        <table class="ts-table">
            <thead>
                <tr>
                    <th>Normalized Indicator</th>
                    <th>Type</th>
                    <th>Threat</th>
                    <th class="text-end">Conf</th>
                    <th>TLP</th>
                    <th>Disposition</th>
                    <th class="text-end">Sightings</th>
                    <th>Last Seen</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($iocs as $row): ?>
                <tr>
                    <td>
                        <a href="/iocs/<?= $view->e($row['ioc_uid']) ?>" class="ts-mono small text-decoration-none fw-semibold"><?= $view->e($row['normalized_value']) ?></a>
                        <?php if ($row['original_value'] !== $row['normalized_value']): ?>
                            <div class="ts-subtle ts-mono ts-fs-xs">Observed: <?= $view->e($row['original_value']) ?></div>
                        <?php endif; ?>
                    </td>
                    <td class="ts-mono small"><?= $view->e(strtoupper((string) $row['indicator_type'])) ?></td>
                    <td><?= $view->component('badge', ['type' => 'severity', 'value' => $row['threat_level'] === 'info' ? 'informational' : (string) $row['threat_level']]) ?></td>
                    <td class="text-end ts-num small"><?= (int) $row['confidence'] ?>%</td>
                    <td class="ts-mono small"><?= $view->e($row['tlp']) ?></td>
                    <td><?= $view->component('badge', ['type' => 'disposition', 'value' => (string) $row['disposition']]) ?></td>
                    <td class="text-end ts-num small"><?= (int) $row['sighting_count'] ?> (<?= (int) $row['case_count'] ?> cases)</td>
                    <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $row['last_seen_at'], $auth->organizationTimezone)) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?= $view->component('pagination', [
        'page' => $page,
        'total' => $total,
        'limit' => $limit,
        'basePath' => '/iocs',
        'queryParams' => $filters,
    ]) ?>
<?php endif; ?>
