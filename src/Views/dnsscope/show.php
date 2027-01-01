<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, mixed> $analysis */
/** @var list<array<string, mixed>> $records */
/** @var array<string, mixed> $spf */
/** @var array<string, mixed> $dmarc */
/** @var array<string, mixed>|null $dkim */
/** @var list<array<string, mixed>> $heuristics */
/** @var string|null $success */
/** @var string|null $error */

$uid = (string) $analysis['analysis_uid'];
$actions = $auth->hasPermission('iocs.create')
    ? '<form method="post" action="/dnsscope/' . $view->e($uid) . '/promote" class="d-inline">' . $view->csrfField() . '<button type="submit" class="btn btn-primary btn-sm">Record Indicators in IOCVault</button></form>'
    : '';
?>
<?= $view->component('page_header', [
    'title' => 'DNSScope — ' . $analysis['query_target'],
    'subtitle' => 'Case ' . $analysis['case_key'] . ' · Resolver: ' . $analysis['resolver_key'] . ' · Status: ' . $analysis['response_status'] . ($analysis['dnssec_ad'] !== null ? (' · DNSSEC AD: ' . ($analysis['dnssec_ad'] ? 'Yes' : 'No')) : ''),
    'actionsHtml' => $actions,
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<div class="row g-4 mb-4">
    <div class="col-lg-6">
        <div class="ts-card h-100">
            <div class="ts-card-header"><h2 class="ts-card-title">Mail Authentication Policy (SPF / DMARC / DKIM)</h2></div>
            <div class="mb-3 pb-2 border-bottom small">
                <div class="fw-semibold mb-1">SPF Policy <?= !empty($spf['present']) ? '(' . (int) ($spf['dns_lookup_count'] ?? 0) . '/10 DNS lookups)' : '(Not found)' ?></div>
                <?php if (!empty($spf['raw'])): ?>
                    <div class="ts-mono mb-1"><?= $view->e($spf['raw']) ?></div>
                <?php endif; ?>
                <?php foreach ($spf['issues'] ?? [] as $iss): ?>
                    <div class="ts-warn mt-1">• <?= $view->e($iss) ?></div>
                <?php endforeach; ?>
                <div class="ts-subtle"><?= $view->e($spf['note'] ?? '') ?></div>
            </div>

            <div class="mb-3 pb-2 border-bottom small">
                <div class="fw-semibold mb-1">DMARC Policy <?= !empty($dmarc['present']) ? '(p=' . $view->e($dmarc['policy'] ?? 'unknown') . ', pct=' . (int) ($dmarc['pct'] ?? 100) . '%)' : '(Not found)' ?></div>
                <?php if (!empty($dmarc['raw'])): ?>
                    <div class="ts-mono mb-1"><?= $view->e($dmarc['raw']) ?></div>
                <?php endif; ?>
                <?php foreach ($dmarc['issues'] ?? [] as $iss): ?>
                    <div class="ts-warn mt-1">• <?= $view->e($iss) ?></div>
                <?php endforeach; ?>
            </div>

            <?php if ($dkim !== null): ?>
                <div class="small">
                    <div class="fw-semibold mb-1">DKIM Selector (<?= $view->e($dkim['selector']) ?>)</div>
                    <div class="ts-muted"><?= $view->e($dkim['note']) ?></div>
                </div>
            <?php endif; ?>
        </div>
    </div>

    <div class="col-lg-6">
        <div class="ts-card h-100">
            <div class="ts-card-header"><h2 class="ts-card-title">Infrastructure &amp; Lexical Heuristics</h2></div>
            <?php if ($heuristics === []): ?>
                <p class="ts-muted small mb-0">No elevated label entropy or ultra-low TTL observations flagged.</p>
            <?php else: ?>
                <div class="d-flex flex-column gap-2">
                    <?php foreach ($heuristics as $h): ?>
                        <div class="p-2 rounded border">
                            <div class="d-flex align-items-center gap-2 mb-1">
                                <?= $view->component('badge', ['type' => 'severity', 'value' => (string) $h['severity']]) ?>
                                <span class="fw-semibold small"><?= $view->e($h['title']) ?></span>
                            </div>
                            <div class="small ts-muted"><?= $view->e($h['explanation']) ?></div>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>

<div class="ts-card mb-4">
    <div class="ts-card-header"><h2 class="ts-card-title">Domain Registration Context (IANA-Bootstrap RDAP)</h2></div>
    <p class="small ts-muted mb-2">RDAP registration metadata is separate from DNS records. Registrant personal contact details (names, emails, phones, postal addresses) are stripped by policy.</p>
    <?php if (empty($analysis['query_kind']) || $analysis['query_kind'] === 'domain'): ?>
        <?php if ($auth->hasPermission('enrichment.run')): ?>
            <form method="post" action="/enrichment/lookup" class="d-flex flex-wrap align-items-center gap-2">
                <?= $view->csrfField() ?>
                <input type="hidden" name="provider_key" value="iana_rdap">
                <input type="hidden" name="indicator_type" value="domain">
                <input type="hidden" name="indicator_value" value="<?= $view->e($analysis['query_target']) ?>">
                <input type="hidden" name="case_id" value="<?= (int) $analysis['case_id'] ?>">
                <input type="hidden" name="redirect_to" value="/dnsscope/<?= $view->e($uid) ?>">
                <div class="form-check me-2">
                    <input class="form-check-input" type="checkbox" name="confirm_external" value="1" id="confirmDnsRdap" required>
                    <label class="form-check-label small" for="confirmDnsRdap">Confirm public RDAP lookup for <code class="ts-mono"><?= $view->e($analysis['query_target']) ?></code></label>
                </div>
                <button type="submit" class="btn btn-secondary btn-sm">Query IANA RDAP</button>
            </form>
        <?php else: ?>
            <div class="small ts-subtle">Requires <code>enrichment.run</code> permission to initiate RDAP lookups.</div>
        <?php endif; ?>
    <?php endif; ?>
</div>

<div class="ts-card">
    <div class="ts-card-header"><h2 class="ts-card-title">Resolved DNS Records (<?= count($records) ?>)</h2></div>
    <?php if ($records === []): ?>
        <p class="ts-muted small mb-0">Resolver returned status <code class="ts-mono"><?= $view->e($analysis['response_status']) ?></code> with 0 answer records.</p>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead><tr><th>Name</th><th>Type</th><th>Value</th><th class="text-end">TTL</th><th>Resolver</th><th>Queried (UTC)</th></tr></thead>
                <tbody>
                <?php foreach ($records as $r): ?>
                    <tr>
                        <td class="ts-mono small"><?= $view->e($r['name']) ?></td>
                        <td class="ts-mono small fw-semibold"><?= $view->e($r['type']) ?></td>
                        <td class="ts-mono small text-break"><?= $view->e($r['value']) ?></td>
                        <td class="text-end ts-num small"><?= $view->e($r['ttl'] ?? '—') ?></td>
                        <td class="ts-mono small"><?= $view->e($r['resolver']) ?></td>
                        <td class="ts-num small ts-subtle"><?= $view->e($r['queried_at_utc']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>
