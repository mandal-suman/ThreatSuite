<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var string $q */
/** @var list<array<string, mixed>> $cases */
/** @var list<array<string, mixed>> $iocs */
/** @var list<array<string, mixed>> $correlations */
?>
<?= $view->component('page_header', [
    'title' => 'Global Investigation Search',
    'subtitle' => "Tenant-scoped search across permitted cases, IOCVault indicators, and correlations in {$auth->organizationName}.",
]) ?>

<form method="get" action="/search" class="ts-card mb-4">
    <div class="row g-2 align-items-end">
        <div class="col-md-9">
            <label for="globalSearchQuery" class="form-label">Search Query (Case key, title, IP, domain, URL, email, hash)</label>
            <input id="globalSearchQuery" type="search" name="q" class="form-control ts-mono" value="<?= $view->e($q) ?>" placeholder="Enter case key, indicator value, domain, or keyword..." autofocus>
        </div>
        <div class="col-md-3 d-flex gap-2">
            <button type="submit" class="btn btn-primary w-100 justify-content-center">
                <i data-lucide="search" width="15" height="15" aria-hidden="true"></i>
                <span>Search</span>
            </button>
        </div>
    </div>
</form>

<?php if ($q === ''): ?>
    <?= $view->component('empty_state', [
        'title' => 'Enter a search term',
        'message' => 'Search simultaneously across accessible investigation cases, canonical IOCs, and cross-module correlation records.',
        'icon' => 'search',
    ]) ?>
<?php elseif ($cases === [] && $iocs === [] && $correlations === []): ?>
    <?= $view->component('empty_state', [
        'title' => 'No matching records found',
        'message' => 'Try a shorter keyword, exact IP address, domain, hash, or case key.',
        'icon' => 'search',
    ]) ?>
<?php else: ?>
    <div class="row g-4">
        <?php if (!empty($cases)): ?>
            <div class="col-12">
                <div class="ts-card">
                    <div class="ts-card-header">
                        <h2 class="ts-card-title">Matching Cases (<?= count($cases) ?>)</h2>
                        <a href="/cases?q=<?= $view->e(urlencode($q)) ?>" class="small">Filter in Cases</a>
                    </div>
                    <div class="ts-table-wrap">
                        <table class="ts-table">
                            <thead><tr><th>Case Key</th><th>Title</th><th>Severity</th><th>Status</th><th>Lead</th></tr></thead>
                            <tbody>
                            <?php foreach ($cases as $c): ?>
                                <tr>
                                    <td class="ts-mono"><a href="/cases/<?= (int) $c['id'] ?>"><?= $view->e($c['case_key']) ?></a></td>
                                    <td><?= $view->e($c['title']) ?></td>
                                    <td><?= $view->component('badge', ['type' => 'severity', 'value' => (string) $c['severity']]) ?></td>
                                    <td><?= $view->component('badge', ['type' => 'status', 'value' => (string) $c['status']]) ?></td>
                                    <td class="small"><?= $view->e($c['lead_analyst_name'] ?? 'Unassigned') ?></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        <?php endif; ?>

        <?php if (!empty($iocs)): ?>
            <div class="col-12">
                <div class="ts-card">
                    <div class="ts-card-header">
                        <h2 class="ts-card-title">Matching IOCVault Indicators (<?= count($iocs) ?>)</h2>
                        <a href="/iocs?q=<?= $view->e(urlencode($q)) ?>" class="small">Filter in IOCVault</a>
                    </div>
                    <div class="ts-table-wrap">
                        <table class="ts-table">
                            <thead><tr><th>Indicator</th><th>Type</th><th>Threat Level</th><th>Confidence</th><th>Disposition</th></tr></thead>
                            <tbody>
                            <?php foreach ($iocs as $i): ?>
                                <tr>
                                    <td class="ts-mono"><a href="/iocs/<?= $view->e($i['ioc_uid']) ?>"><?= $view->e($i['normalized_value']) ?></a></td>
                                    <td class="ts-mono small"><?= $view->e(strtoupper((string) $i['indicator_type'])) ?></td>
                                    <td><?= $view->component('badge', ['type' => 'severity', 'value' => (string) $i['threat_level']]) ?></td>
                                    <td class="ts-num"><?= (int) $i['confidence'] ?>%</td>
                                    <td><?= $view->component('badge', ['type' => 'disposition', 'value' => (string) $i['disposition']]) ?></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        <?php endif; ?>

        <?php if (!empty($correlations)): ?>
            <div class="col-12">
                <div class="ts-card">
                    <div class="ts-card-header">
                        <h2 class="ts-card-title">Matching Correlations (<?= count($correlations) ?>)</h2>
                        <a href="/correlations?q=<?= $view->e(urlencode($q)) ?>" class="small">Filter in Correlations</a>
                    </div>
                    <div class="ts-table-wrap">
                        <table class="ts-table">
                            <thead><tr><th>Indicator</th><th>Case</th><th>Source</th><th>Context</th><th>Disposition</th></tr></thead>
                            <tbody>
                            <?php foreach ($correlations as $co): ?>
                                <tr>
                                    <td class="ts-mono small"><?= $view->e($co['normalized_value']) ?></td>
                                    <td class="ts-mono small"><a href="/cases/<?= (int) $co['case_id'] ?>?tab=correlations"><?= $view->e($co['case_key']) ?></a></td>
                                    <td class="small"><?= $view->e($co['source_module']) ?></td>
                                    <td class="small ts-muted"><?= $view->e($co['context_summary']) ?></td>
                                    <td><?= $view->component('badge', ['type' => 'disposition', 'value' => (string) $co['disposition']]) ?></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        <?php endif; ?>
    </div>
<?php endif; ?>
