<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $activeProviders */
/** @var list<array<string, mixed>> $conditionalProviders */
/** @var list<array<string, mixed>> $deprecatedProviders */
/** @var bool $hasApprovedIpReputation */
/** @var array<string, array<string, mixed>> $registry */
/** @var string|null $success */
/** @var string|null $error */

$accessLabels = [
    'public_no_key' => 'Public (No Key)',
    'free_api_key' => 'Free API Key',
    'paid_key' => 'Paid Licence Required',
];
$commercialLabels = [
    'allowed' => 'Allowed',
    'allowed_with_attribution' => 'Allowed w/ Attribution',
    'conditional_review' => 'Review Required',
    'non_commercial_only' => 'Non-Commercial Only',
    'paid_license_required' => 'Paid Licence Required',
];
?>
<?= $view->component('page_header', [
    'title' => 'External Intelligence Providers',
    'subtitle' => 'Licensing-aware provider catalogue. Free access does not imply commercial permission. ThreatSuite internal quotas are tracked separately from vendor limits.',
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<?php if (!$hasApprovedIpReputation): ?>
    <div class="alert alert-warning small mb-3" role="status">
        <strong>Coverage Notice:</strong> No approved external IP reputation source is currently configured.
        IPinfo Lite provides country and basic ASN context only — it is <em>not</em> an abuse reputation verdict.
        ThreatSuite continues using local log detections, historical IOC sightings, correlations, and analyst review.
    </div>
<?php endif; ?>

<h2 class="h6 text-uppercase ts-subtle mb-2">Active Providers (Commercially Usable / Public Protocols)</h2>
<div class="d-flex flex-column gap-3 mb-4">
    <?php foreach ($activeProviders as $p): ?>
        <?php
        $key = (string) $p['provider_key'];
        $def = $registry[$key] ?? [];
        $accessModel = (string) ($p['access_model'] ?? $def['access_model'] ?? 'free_api_key');
        $commercialStatus = (string) ($p['commercial_status'] ?? $def['commercial_status'] ?? 'conditional_review');
        $requiresKey = ((int) $p['requires_api_key']) === 1;
        $credLabel = $requiresKey ? strtoupper((string) $p['credential_status']) : 'NOT REQUIRED';
        ?>
        <div class="ts-card">
            <div class="ts-card-header flex-wrap gap-2">
                <div>
                    <h3 class="ts-card-title d-inline"><?= $view->e($p['display_name']) ?></h3>
                    <span class="ts-pill <?= ((int) $p['enabled'] === 1) ? 'ts-result-success' : 'ts-status-pending' ?> ms-2">
                        <?= ((int) $p['enabled'] === 1) ? 'Enabled' : 'Disabled' ?>
                    </span>
                    <span class="ts-pill ts-status-open ms-1"><?= $view->e($accessLabels[$accessModel] ?? $accessModel) ?></span>
                    <span class="ts-pill ts-status-investigating ms-1"><?= $view->e($commercialLabels[$commercialStatus] ?? $commercialStatus) ?></span>
                    <span class="ts-pill ts-status-open ms-1">Key: <?= $view->e($credLabel) ?></span>
                </div>
                <div class="small ts-subtle">
                    Types: <span class="ts-mono"><?= $view->e(implode(', ', $def['supported_types'] ?? [])) ?></span> ·
                    ThreatSuite internal limit: <span class="ts-num"><?= (int) $p['quota_used_today'] ?> / <?= (int) ($p['internal_quota_limit'] ?? $p['daily_quota_limit']) ?></span> / day
                </div>
            </div>

            <div class="small ts-muted mb-2">
                <strong>Category:</strong> <?= $view->e(str_replace('_', ' ', (string) ($p['category'] ?? $def['category'] ?? ''))) ?> ·
                <strong>Vendor quota:</strong> <?= $view->e((string) ($def['vendor_quota_label'] ?? ($p['vendor_quota_limit'] !== null ? $p['vendor_quota_limit'] : 'Not specified'))) ?> ·
                <strong>Cache TTL:</strong> <?= (int) $p['cache_ttl_seconds'] ?>s
                <?php if (!empty($p['last_health_status']) && $p['last_health_status'] !== 'not_checked'): ?>
                    · <strong>Health:</strong> <?= $view->e($p['last_health_status']) ?>
                <?php endif; ?>
                <?php if (!empty($p['last_success_at'])): ?>
                    · <strong>Last success:</strong> <?= $view->e($p['last_success_at']) ?> UTC
                <?php endif; ?>
                <?php if (!empty($p['last_error_class'])): ?>
                    · <span class="text-warning">Last error: <?= $view->e($p['last_error_class']) ?></span>
                <?php endif; ?>
            </div>

            <div class="small ts-muted mb-2">
                <strong>Terms:</strong> <?= $view->e($def['terms_label'] ?? $p['terms_profile']) ?>
                <?php if (!empty($def['terms_url'])): ?>
                    · <a href="<?= $view->e($def['terms_url']) ?>" target="_blank" rel="noopener noreferrer">Terms</a>
                <?php endif; ?>
                <?php if (!empty($def['documentation_url'])): ?>
                    · <a href="<?= $view->e($def['documentation_url']) ?>" target="_blank" rel="noopener noreferrer">API Docs</a>
                <?php endif; ?>
            </div>

            <?php if (!empty($def['attribution_text'])): ?>
                <div class="small ts-subtle mb-3">
                    <strong>Attribution:</strong> <?= $view->e($def['attribution_text']) ?>
                </div>
            <?php endif; ?>

            <?php if ($auth->hasPermission('enrichment.configure')): ?>
                <form method="post" action="/admin/providers/<?= $view->e($key) ?>/configure" class="row g-2 align-items-end">
                    <?= $view->csrfField() ?>
                    <div class="col-md-2">
                        <label class="form-label">State</label>
                        <select name="enabled" class="form-select form-select-sm">
                            <option value="0" <?= ((int) $p['enabled'] === 0) ? 'selected' : '' ?>>Disabled</option>
                            <option value="1" <?= ((int) $p['enabled'] === 1) ? 'selected' : '' ?>>Enabled</option>
                        </select>
                    </div>
                    <?php if ($requiresKey): ?>
                        <div class="col-md-4">
                            <label class="form-label">API Credential (blank keeps existing)</label>
                            <input type="password" name="api_key" class="form-control form-control-sm ts-mono" autocomplete="new-password" placeholder="<?= $p['credential_status'] === 'configured' ? 'Configured (masked)' : 'Enter API key' ?>">
                        </div>
                    <?php endif; ?>
                    <div class="col-md-2">
                        <label class="form-label">Cache TTL (sec)</label>
                        <input type="number" name="cache_ttl_seconds" class="form-control form-control-sm" min="60" max="604800" value="<?= (int) $p['cache_ttl_seconds'] ?>">
                    </div>
                    <div class="col-md-2">
                        <label class="form-label">ThreatSuite Internal Limit/Day</label>
                        <input type="number" name="daily_quota_limit" class="form-control form-control-sm" min="1" max="100000" value="<?= (int) ($p['internal_quota_limit'] ?? $p['daily_quota_limit']) ?>">
                    </div>
                    <div class="col-md-2 d-flex gap-1">
                        <button type="submit" class="btn btn-primary btn-sm flex-grow-1 justify-content-center">Save</button>
                    </div>
                </form>
                <div class="mt-2 d-flex gap-2">
                    <form method="post" action="/admin/providers/<?= $view->e($key) ?>/test" class="d-inline">
                        <?= $view->csrfField() ?>
                        <button type="submit" class="btn btn-secondary btn-sm">Test Connection</button>
                    </form>
                    <?php if ($requiresKey && $p['credential_status'] === 'configured'): ?>
                        <form method="post" action="/admin/providers/<?= $view->e($key) ?>/revoke" class="d-inline">
                            <?= $view->csrfField() ?>
                            <button type="submit" class="btn btn-outline-danger btn-sm">Revoke Credential</button>
                        </form>
                    <?php endif; ?>
                </div>
            <?php endif; ?>
        </div>
    <?php endforeach; ?>
</div>

<?php if ($conditionalProviders !== []): ?>
    <h2 class="h6 text-uppercase ts-subtle mb-2">Conditional Providers (Terms Review Required)</h2>
    <div class="d-flex flex-column gap-3 mb-4">
        <?php foreach ($conditionalProviders as $p): ?>
            <?php $key = (string) $p['provider_key']; $def = $registry[$key] ?? []; ?>
            <div class="ts-card border-warning">
                <div class="ts-card-header flex-wrap gap-2">
                    <div>
                        <h3 class="ts-card-title d-inline"><?= $view->e($p['display_name']) ?></h3>
                        <span class="ts-pill ts-status-pending ms-2">Conditional — Disabled</span>
                        <span class="ts-pill ts-status-open ms-1">Review Required</span>
                    </div>
                    <div class="small ts-subtle">
                        Types: <span class="ts-mono"><?= $view->e(implode(', ', $def['supported_types'] ?? [])) ?></span>
                    </div>
                </div>
                <p class="small ts-muted mb-2">
                    <strong>Unmet Condition:</strong> <?= $view->e((string) ($def['condition_note'] ?? $def['terms_label'] ?? 'Terms review pending.')) ?>
                    <?php if (!empty($def['terms_url'])): ?>
                        · <a href="<?= $view->e($def['terms_url']) ?>" target="_blank" rel="noopener noreferrer">Terms</a>
                    <?php endif; ?>
                </p>
                <?php if ($auth->hasPermission('enrichment.configure')): ?>
                    <form method="post" action="/admin/providers/<?= $view->e($key) ?>/review-terms" class="row g-2 align-items-end">
                        <?= $view->csrfField() ?>
                        <div class="col-md-8">
                            <label class="form-label">Terms Review Note</label>
                            <input type="text" name="review_note" class="form-control form-control-sm" placeholder="Record reviewer &amp; Cisco EULA verification reference" required maxlength="240">
                        </div>
                        <div class="col-md-4">
                            <button type="submit" class="btn btn-warning btn-sm w-100">Record Terms Approval</button>
                        </div>
                    </form>
                <?php endif; ?>
            </div>
        <?php endforeach; ?>
    </div>
<?php endif; ?>

<?php if ($deprecatedProviders !== []): ?>
    <details class="ts-card mb-4">
        <summary class="fw-semibold cursor-pointer">
            Deprecated Providers (<?= count($deprecatedProviders) ?> retired — historical records preserved, no outbound calls)
        </summary>
        <div class="mt-3">
            <?php if ($auth->hasPermission('enrichment.configure')): ?>
                <form method="post" action="/admin/providers/purge-deprecated-credentials" class="mb-3">
                    <?= $view->csrfField() ?>
                    <button type="submit" class="btn btn-outline-danger btn-sm">Purge Stored Deprecated Credentials</button>
                    <span class="small ts-subtle ms-2">Removes encrypted keys from ThreatSuite with a redacted audit event. Historical results remain intact.</span>
                </form>
            <?php endif; ?>
            <div class="d-flex flex-column gap-2">
                <?php foreach ($deprecatedProviders as $p): ?>
                    <?php $key = (string) $p['provider_key']; $def = $registry[$key] ?? []; ?>
                    <div class="p-2 border rounded small">
                        <div class="d-flex justify-content-between align-items-center flex-wrap gap-1">
                            <strong><?= $view->e($p['display_name']) ?></strong>
                            <span class="ts-pill ts-status-closed">Deprecated — Retired</span>
                        </div>
                        <div class="ts-muted mt-1"><?= $view->e((string) ($def['deprecation_reason'] ?? $def['terms_label'] ?? 'Retired due to licensing restrictions.')) ?></div>
                        <div class="ts-subtle mt-1">
                            Credential status: <?= $view->e(strtoupper((string) $p['credential_status'])) ?>
                            <?php if (!empty($def['terms_url'])): ?>
                                · <a href="<?= $view->e($def['terms_url']) ?>" target="_blank" rel="noopener noreferrer">Licensing reference</a>
                            <?php endif; ?>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
    </details>
<?php endif; ?>

<div class="ts-card">
    <h2 class="ts-card-title mb-2">Source Attribution &amp; Data Notices</h2>
    <ul class="small ts-muted mb-0">
        <li><strong>NVD CVE API 2.0:</strong> This product uses data from the NVD API but is not endorsed or certified by the NVD.</li>
        <li><strong>IPinfo Lite:</strong> IP address data powered by IPinfo Lite (CC BY-SA 4.0).</li>
        <li><strong>CIRCL Hashlookup:</strong> Known-file data provided by CIRCL Hashlookup (CC-BY). Presence in a reference dataset does not prove benign or malicious status.</li>
        <li><strong>FIRST EPSS:</strong> Exploit Prediction Scoring System (EPSS) data provided by FIRST.</li>
    </ul>
</div>
