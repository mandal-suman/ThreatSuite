<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $correlations */
/** @var int $total */
/** @var int $page */
/** @var int $limit */
/** @var array<string, string> $filters */
/** @var list<array<string, mixed>> $cases */
/** @var string|null $success */
/** @var string|null $error */

$caseNodes = [];
$iocNodes = [];
$edges = [];
foreach (array_slice($correlations, 0, 8) as $co) {
    $ck = (string) ($co['case_key'] ?? '');
    $iv = (string) ($co['normalized_value'] ?? '');
    if ($ck !== '' && !in_array($ck, $caseNodes, true)) {
        $caseNodes[] = $ck;
    }
    if ($iv !== '' && !in_array($iv, $iocNodes, true)) {
        $iocNodes[] = $iv;
    }
    if ($ck !== '' && $iv !== '') {
        $edges[] = ['case' => $ck, 'ioc' => $iv];
    }
}
$graphHeight = max(220, max(count($caseNodes), count($iocNodes)) * 46 + 36);
?>
<?= $view->component('page_header', [
    'title' => 'Cross-Module Indicator Correlations',
    'subtitle' => "Tenant-scoped indicator matches linking EnvelopeX, LogSleuth, IOCVault, URLScope, DNSScope, and prior cases ({$total} matches).",
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<form method="get" action="/correlations" class="ts-card mb-4">
    <div class="row g-2 align-items-end">
        <div class="col-md-3">
            <label for="corrFilterQ" class="form-label">Search Indicator / Case / Context</label>
            <input id="corrFilterQ" type="text" name="q" class="form-control form-control-sm ts-mono" value="<?= $view->e($filters['q'] ?? '') ?>">
        </div>
        <div class="col-md-2">
            <label for="corrFilterModule" class="form-label">Source Module</label>
            <select id="corrFilterModule" name="source_module" class="form-select form-select-sm">
                <option value="">All modules</option>
                <?php foreach (['envelopex', 'logsleuth', 'iocvault', 'urlscope', 'dnsscope'] as $m): ?>
                    <option value="<?= $m ?>" <?= (($filters['source_module'] ?? '') === $m) ? 'selected' : '' ?>><?= ucfirst($m) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label for="corrFilterType" class="form-label">Indicator Type</label>
            <select id="corrFilterType" name="indicator_type" class="form-select form-select-sm">
                <option value="">All types</option>
                <?php foreach (['ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256'] as $t): ?>
                    <option value="<?= $t ?>" <?= (($filters['indicator_type'] ?? '') === $t) ? 'selected' : '' ?>><?= strtoupper($t) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-3">
            <label for="corrFilterDisposition" class="form-label">Disposition</label>
            <select id="corrFilterDisposition" name="disposition" class="form-select form-select-sm">
                <option value="">All dispositions</option>
                <?php foreach (['needs_review', 'relevant', 'expected_benign', 'false_positive'] as $d): ?>
                    <option value="<?= $d ?>" <?= (($filters['disposition'] ?? '') === $d) ? 'selected' : '' ?>><?= ucwords(str_replace('_', ' ', $d)) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2 d-flex gap-2">
            <button type="submit" class="btn btn-primary btn-sm flex-grow-1 justify-content-center">Filter</button>
            <a href="/correlations" class="btn btn-secondary btn-sm">Clear</a>
        </div>
    </div>
</form>

<?php if ($correlations === []): ?>
    <?= $view->component('empty_state', [
        'title' => 'No correlations recorded yet',
        'message' => 'Correlations are generated when parsed artifacts share normalized indicators with IOCVault or prior cases.',
        'icon' => 'git-merge',
    ]) ?>
<?php else: ?>
    <?php if (!empty($edges)): ?>
        <div class="ts-card mb-4">
            <div class="ts-card-header">
                <h2 class="ts-card-title">
                    <i data-lucide="git-branch" width="15" height="15" aria-hidden="true"></i>
                    <span>Relationship Map (Top <?= count($edges) ?> Visible Links)</span>
                </h2>
                <span class="ts-subtle small">Left: Cases · Right: Normalized Indicators</span>
            </div>
            <div class="ts-graph-canvas">
                <svg class="ts-graph-svg" viewBox="0 0 760 <?= $graphHeight ?>" role="img" aria-label="Case to Indicator correlation relationship graph">
                    <?php
                    $caseY = [];
                    foreach ($caseNodes as $idx => $ck) {
                        $caseY[$ck] = 36 + ($idx * 44);
                    }
                    $iocY = [];
                    foreach ($iocNodes as $idx => $iv) {
                        $iocY[$iv] = 36 + ($idx * 44);
                    }
                    ?>
                    <?php foreach ($edges as $edge): ?>
                        <line class="ts-graph-edge" x1="210" y1="<?= $caseY[$edge['case']] ?>" x2="500" y2="<?= $iocY[$edge['ioc']] ?>"></line>
                    <?php endforeach; ?>
                    <?php foreach ($caseNodes as $ck): ?>
                        <?php $y = $caseY[$ck]; ?>
                        <rect class="ts-graph-node-case" x="20" y="<?= $y - 15 ?>" width="190" height="30" rx="4"></rect>
                        <text class="ts-graph-label" x="32" y="<?= $y + 4 ?>"><?= $view->e($ck) ?></text>
                    <?php endforeach; ?>
                    <?php foreach ($iocNodes as $iv): ?>
                        <?php
                        $y = $iocY[$iv];
                        $shortIv = mb_strlen($iv) > 28 ? mb_substr($iv, 0, 26) . '…' : $iv;
                        ?>
                        <rect class="ts-graph-node-ioc" x="500" y="<?= $y - 15 ?>" width="240" height="30" rx="4"></rect>
                        <text class="ts-graph-label" x="512" y="<?= $y + 4 ?>"><?= $view->e($shortIv) ?></text>
                    <?php endforeach; ?>
                </svg>
            </div>
        </div>
    <?php endif; ?>

    <div class="ts-table-wrap mb-3">
        <table class="ts-table">
            <thead>
                <tr>
                    <th>Indicator</th>
                    <th>Case</th>
                    <th>Match Provenance</th>
                    <th>Context</th>
                    <th>Last Matched</th>
                    <th>Disposition</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($correlations as $co): ?>
                <tr>
                    <td>
                        <div class="ts-mono small fw-semibold"><?= $view->e($co['normalized_value']) ?></div>
                        <div class="ts-subtle small"><?= $view->e(strtoupper((string) $co['indicator_type'])) ?> · <?= $view->e($co['source_module']) ?></div>
                    </td>
                    <td><a href="/cases/<?= (int) $co['case_id'] ?>?tab=correlations" class="ts-mono small"><?= $view->e($co['case_key']) ?></a></td>
                    <td class="small">
                        <?= $view->e(ucwords(str_replace('_', ' ', (string) $co['match_source']))) ?>
                        <?php if (!empty($co['related_case_key'])): ?>
                            <div class="ts-mono ts-subtle">Related: <a href="/cases/<?= (int) $co['related_case_id'] ?>"><?= $view->e($co['related_case_key']) ?></a></div>
                        <?php elseif (!empty($co['ioc_uid'])): ?>
                            <div class="ts-mono ts-subtle"><a href="/iocs/<?= $view->e($co['ioc_uid']) ?>">Open IOCVault Record</a></div>
                        <?php endif; ?>
                    </td>
                    <td class="small ts-muted"><?= $view->e($co['context_summary']) ?></td>
                    <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $co['last_matched_at'], $auth->organizationTimezone)) ?></td>
                    <td>
                        <form method="post" action="/correlations/<?= $view->e($co['correlation_uid']) ?>/disposition" class="d-inline-flex gap-1 align-items-center">
                            <?= $view->csrfField() ?>
                            <select name="disposition" class="form-select form-select-sm ts-select-auto" aria-label="Disposition">
                                <?php foreach (['needs_review', 'relevant', 'expected_benign', 'false_positive'] as $disp): ?>
                                    <option value="<?= $disp ?>" <?= ($co['disposition'] === $disp) ? 'selected' : '' ?>><?= ucwords(str_replace('_', ' ', $disp)) ?></option>
                                <?php endforeach; ?>
                            </select>
                            <button type="submit" class="btn btn-secondary btn-sm">Save</button>
                        </form>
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
        'basePath' => '/correlations',
        'queryParams' => $filters,
    ]) ?>
<?php endif; ?>
