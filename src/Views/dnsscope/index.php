<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $analyses */
/** @var list<array<string, mixed>> $cases */
/** @var int $selectedCaseId */
/** @var string $prefillTarget */
/** @var string|null $success */
/** @var string|null $error */
?>
<?= $view->component('page_header', [
    'title' => 'DNSScope — DNS Threat Investigation',
    'subtitle' => 'Query A, AAAA, MX, NS, TXT, CNAME, SOA, or PTR records and evaluate SPF, DMARC, DKIM, TTL, and entropy heuristics.',
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<?php if ($auth->hasPermission('analysis.run')): ?>
    <form method="post" action="/dnsscope/query" class="ts-card mb-4" data-ts-submit-lock="1">
        <?= $view->csrfField() ?>
        <div class="ts-card-header"><h2 class="ts-card-title">Run DNS Investigation Query</h2></div>
        <div class="row g-3 align-items-end">
            <div class="col-md-3">
                <label for="dnsCase" class="form-label">Target Case <span class="ts-subtle">(Required)</span></label>
                <select id="dnsCase" name="case_id" class="form-select form-select-sm" required>
                    <option value="">Select a case...</option>
                    <?php foreach ($cases as $c): ?>
                        <option value="<?= (int) $c['id'] ?>" <?= ($selectedCaseId === (int) $c['id']) ? 'selected' : '' ?>>
                            <?= $view->e($c['case_key']) ?> — <?= $view->e($c['title']) ?>
                        </option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-4">
                <label for="dnsTarget" class="form-label">Domain or IP (for PTR) <span class="ts-subtle">(Required)</span></label>
                <input type="text" id="dnsTarget" name="target" class="form-control form-control-sm ts-mono" required value="<?= $view->e($prefillTarget) ?>" placeholder="example.com or 203.0.113.10">
            </div>
            <div class="col-md-2">
                <label for="dnsResolver" class="form-label">Resolver</label>
                <select id="dnsResolver" name="resolver" class="form-select form-select-sm">
                    <option value="system">System Resolver (Local)</option>
                    <option value="google_doh">Google DoH (8.8.8.8)</option>
                    <option value="cloudflare_doh">Cloudflare DoH (1.1.1.1)</option>
                </select>
            </div>
            <div class="col-md-2">
                <label for="dnsDkim" class="form-label">DKIM Selector (Opt)</label>
                <input type="text" id="dnsDkim" name="dkim_selector" class="form-control form-control-sm ts-mono" placeholder="selector1">
            </div>
            <div class="col-md-1">
                <button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Query</button>
            </div>
        </div>
    </form>
<?php endif; ?>

<div class="ts-card">
    <div class="ts-card-header"><h2 class="ts-card-title">Recent DNSScope Queries</h2></div>
    <?php if ($analyses === []): ?>
        <?= $view->component('empty_state', [
            'title' => 'No DNS queries recorded yet',
            'message' => 'Query a domain or IP address above or pivot from EnvelopeX / URLScope / LogSleuth.',
            'icon' => 'network',
        ]) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead><tr><th>Target</th><th>Case</th><th>Resolver</th><th>Response Status</th><th>Queried</th><th class="text-end">Inspect</th></tr></thead>
                <tbody>
                <?php foreach ($analyses as $a): ?>
                    <tr>
                        <td><a href="/dnsscope/<?= $view->e($a['analysis_uid']) ?>" class="ts-mono small text-decoration-none fw-semibold"><?= $view->e($a['query_target']) ?></a></td>
                        <td><a href="/cases/<?= (int) $a['case_id'] ?>" class="ts-mono small text-decoration-none"><?= $view->e($a['case_key']) ?></a></td>
                        <td class="ts-mono small"><?= $view->e($a['resolver_key']) ?></td>
                        <td><span class="ts-pill ts-status-open"><?= $view->e($a['response_status']) ?></span></td>
                        <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $a['analyzed_at'], $auth->organizationTimezone)) ?></td>
                        <td class="text-end"><a href="/dnsscope/<?= $view->e($a['analysis_uid']) ?>" class="btn btn-secondary btn-sm">Open</a></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>
