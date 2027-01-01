<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, mixed> $analysis */
/** @var array<string, mixed> $parsedParts */
/** @var list<array<string, mixed>> $signals */
/** @var list<array<string, mixed>> $hops */
/** @var array<string, mixed>|null $tls */
/** @var list<array<string, mixed>> $enrichments */
/** @var list<array<string, mixed>> $urlProviders */
/** @var string|null $success */
/** @var string|null $error */

$uid = (string) $analysis['analysis_uid'];
$actions = '<a href="/dnsscope?case_id=' . (int) $analysis['case_id'] . '&amp;target=' . rawurlencode((string) $analysis['host']) . '" class="btn btn-secondary btn-sm">Pivot Host to DNSScope</a> ';
if ($auth->hasPermission('iocs.create')) {
    $actions .= '<form method="post" action="/urlscope/' . $view->e($uid) . '/promote" class="d-inline">' . $view->csrfField() . '<button type="submit" class="btn btn-primary btn-sm">Record in IOCVault</button></form>';
}
?>
<?= $view->component('page_header', [
    'title' => 'URLScope — ' . $analysis['host'],
    'subtitle' => 'Case ' . $analysis['case_key'] . ' · Passive structure & SSRF-hardened inspection (page content is never rendered or executed).',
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
            <div class="ts-card-header"><h2 class="ts-card-title">Parsed URL Components</h2></div>
            <dl class="row g-2 small mb-0">
                <dt class="col-4 ts-subtle">Redacted URL</dt>
                <dd class="col-8 ts-mono mb-1"><?= $view->e($analysis['redacted_url']) ?></dd>
                <dt class="col-4 ts-subtle">Scheme</dt>
                <dd class="col-8 ts-mono mb-1"><?= $view->e($parsedParts['scheme'] ?? '') ?></dd>
                <dt class="col-4 ts-subtle">Host (ASCII)</dt>
                <dd class="col-8 ts-mono mb-1"><?= $view->e($parsedParts['punycode_host'] ?? ($parsedParts['host'] ?? '')) ?></dd>
                <dt class="col-4 ts-subtle">Unicode Host</dt>
                <dd class="col-8 ts-mono mb-1"><?= $view->e($parsedParts['unicode_host'] ?? '') ?></dd>
                <dt class="col-4 ts-subtle">Port</dt>
                <dd class="col-8 ts-num mb-1"><?= $view->e($parsedParts['port'] ?? 'Default') ?></dd>
                <dt class="col-4 ts-subtle">Decoded Path</dt>
                <dd class="col-8 ts-mono mb-1"><?= $view->e($parsedParts['percent_decoded_path'] ?? '/') ?></dd>
                <dt class="col-4 ts-subtle">Redacted Query</dt>
                <dd class="col-8 ts-mono mb-0"><?= $view->e(($parsedParts['query_redacted'] ?? '') !== '' ? $parsedParts['query_redacted'] : '—') ?></dd>
            </dl>
        </div>
    </div>

    <div class="col-lg-6">
        <div class="ts-card h-100">
            <div class="ts-card-header"><h2 class="ts-card-title">Lexical &amp; Structural Risk Signals</h2></div>
            <?php if ($signals === []): ?>
                <p class="ts-muted small mb-0">No lexical risk patterns matched. Note: absence of lexical signals does not mean a URL is safe.</p>
            <?php else: ?>
                <div class="d-flex flex-column gap-2">
                    <?php foreach ($signals as $s): ?>
                        <div class="p-2 rounded border">
                            <div class="d-flex align-items-center gap-2 mb-1">
                                <?= $view->component('badge', ['type' => 'severity', 'value' => (string) $s['severity']]) ?>
                                <span class="fw-semibold small"><?= $view->e($s['title']) ?></span>
                            </div>
                            <div class="small ts-muted"><?= $view->e($s['explanation']) ?></div>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>

<?php if ((int) $analysis['redirect_inspected'] === 1): ?>
    <div class="ts-card mb-4">
        <div class="ts-card-header"><h2 class="ts-card-title">Controlled Redirect Inspection (Header-Only)</h2></div>
        <div class="ts-table-wrap mb-3">
            <table class="ts-table">
                <thead><tr><th>Hop</th><th>URL</th><th>Status</th><th>Resolved IP</th><th>Policy Result</th></tr></thead>
                <tbody>
                <?php foreach ($hops as $h): ?>
                    <tr>
                        <td class="ts-num small">#<?= (int) $h['hop'] ?></td>
                        <td class="ts-mono small text-break"><?= $view->e($h['url']) ?></td>
                        <td class="ts-num small"><?= $view->e($h['status_code'] ?? '—') ?></td>
                        <td class="ts-mono small"><?= $view->e($h['resolved_ip'] ?? '—') ?></td>
                        <td class="small">
                            <span class="ts-mono"><?= $view->e($h['policy_status']) ?></span>
                            <div class="ts-subtle"><?= $view->e($h['note']) ?></div>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php if ($tls !== null): ?>
            <div class="small ts-muted">
                <strong>TLS Certificate Metadata:</strong> Subject CN: <span class="ts-mono"><?= $view->e($tls['subject_cn'] ?? '—') ?></span> |
                Issuer: <span class="ts-mono"><?= $view->e($tls['issuer_cn'] ?? '—') ?></span> |
                Valid: <span class="ts-num"><?= $view->e($tls['valid_from_utc'] ?? '') ?> .. <?= $view->e($tls['valid_to_utc'] ?? '') ?></span>
                <span class="ts-subtle">(<?= $view->e($tls['note'] ?? '') ?>)</span>
            </div>
        <?php endif; ?>
    </div>
<?php endif; ?>

<div class="ts-card mb-4">
    <div class="ts-card-header"><h2 class="ts-card-title">Domain Registration Context (IANA-Bootstrap RDAP)</h2></div>
    <p class="small ts-muted mb-2">Registration metadata retrieved via IANA-bootstrapped RDAP. Registrant PII is stripped by policy. Registration data does not prove trust or maliciousness.</p>
    <?php if ($auth->hasPermission('enrichment.run') && filter_var(trim((string) $analysis['host'], '[]'), FILTER_VALIDATE_IP) === false): ?>
        <form method="post" action="/enrichment/lookup" class="d-flex flex-wrap align-items-center gap-2">
            <?= $view->csrfField() ?>
            <input type="hidden" name="provider_key" value="iana_rdap">
            <input type="hidden" name="indicator_type" value="domain">
            <input type="hidden" name="indicator_value" value="<?= $view->e($analysis['host']) ?>">
            <input type="hidden" name="case_id" value="<?= (int) $analysis['case_id'] ?>">
            <input type="hidden" name="redirect_to" value="/urlscope/<?= $view->e($uid) ?>">
            <div class="form-check me-2">
                <input class="form-check-input" type="checkbox" name="confirm_external" value="1" id="confirmUrlRdap" required>
                <label class="form-check-label small" for="confirmUrlRdap">Confirm public RDAP lookup for <code class="ts-mono"><?= $view->e($analysis['host']) ?></code></label>
            </div>
            <button type="submit" class="btn btn-secondary btn-sm">Query IANA RDAP</button>
        </form>
    <?php endif; ?>
</div>

<div class="ts-card">
    <div class="ts-card-header"><h2 class="ts-card-title">External URL Reputation (Explicit Analyst Action)</h2></div>
    <?php if ($auth->hasPermission('enrichment.run') && $urlProviders !== []): ?>
        <form method="post" action="/enrichment/lookup" class="p-3 rounded border mb-3" data-ts-submit-lock="1">
            <?= $view->csrfField() ?>
            <input type="hidden" name="provider_key" value="<?= $view->e($urlProviders[0]['provider_key']) ?>">
            <input type="hidden" name="indicator_type" value="url">
            <input type="hidden" name="indicator_value" value="<?= $view->e($analysis['normalized_url']) ?>">
            <input type="hidden" name="case_id" value="<?= (int) $analysis['case_id'] ?>">
            <input type="hidden" name="redirect_to" value="/urlscope/<?= $view->e($uid) ?>">
            <div class="ts-alert ts-alert-warning mb-2">
                <div>External disclosure notice: submitting to <strong><?= $view->e($urlProviders[0]['display_name']) ?></strong> sends the URL (<code class="ts-mono"><?= $view->e($analysis['redacted_url']) ?></code>) outside ThreatSuite with visibility <strong><?= $view->e($urlProviders[0]['visibility_default']) ?></strong>.</div>
            </div>
            <div class="d-flex justify-content-between align-items-center flex-wrap gap-2">
                <div class="form-check">
                    <input class="form-check-input" type="checkbox" name="confirm_external" value="1" id="confirmUrlExt" required>
                    <label class="form-check-label small" for="confirmUrlExt">I confirm this URL contains no secrets/internal hostnames and authorize external lookup.</label>
                </div>
                <button type="submit" class="btn btn-primary btn-sm">Submit Explicit External Lookup</button>
            </div>
        </form>
    <?php else: ?>
        <p class="small ts-muted mb-2">External URL lookups are disabled or no URL reputation provider is enabled under External Providers.</p>
    <?php endif; ?>

    <?php if ($enrichments !== []): ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead><tr><th>Provider</th><th>Status</th><th>Provider Verdict</th><th>Fetched (UTC)</th></tr></thead>
                <tbody>
                <?php foreach ($enrichments as $en): ?>
                    <tr>
                        <td class="ts-mono small"><?= $view->e($en['provider_key']) ?></td>
                        <td class="small"><?= $view->e($en['status']) ?></td>
                        <td class="small"><?= $view->e($en['provider_result'] ?? ($en['error_message'] ?? '—')) ?></td>
                        <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime($en['fetched_at'], $auth->organizationTimezone)) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>
