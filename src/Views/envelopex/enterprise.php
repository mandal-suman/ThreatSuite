<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $relays */
/** @var list<array<string, mixed>> $taxonomy */
/** @var list<array<string, mixed>> $connectors */
/** @var array<string, string> $connectorTypes */
/** @var list<array<string, mixed>> $webhooks */
/** @var list<array<string, mixed>> $deliveries */
/** @var list<array<string, mixed>> $reporterSubmissions */
/** @var array<string, string> $reporterStatuses */
/** @var list<array<string, mixed>> $cases */
/** @var string|null $success */
/** @var string|null $error */
?>
<?= $view->component('page_header', [
    'title' => 'EnvelopeX — Enterprise Connectors, Trust Infrastructure & Reporting',
    'subtitle' => 'Configure trusted mail relays, custom classification taxonomy, employee phishing reporting, M365/Workspace connectors, and signed webhooks.',
    'actionsHtml' => '<a href="/envelopex" class="btn btn-secondary btn-sm">Back to EnvelopeX Workbench</a>',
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
            <div class="ts-card-header"><h2 class="ts-card-title">Trusted Mail Relay Infrastructure (SMTP Trace Trust)</h2></div>
            <?php if ($auth->hasPermission('settings.manage')): ?>
                <form method="post" action="/envelopex/enterprise/relays" class="row g-2 mb-3 align-items-end">
                    <?= $view->csrfField() ?>
                    <div class="col-md-4"><label class="form-label">Label</label><input type="text" name="label" class="form-control form-control-sm" required placeholder="Corp MX Gateway"></div>
                    <div class="col-md-3">
                        <label class="form-label">Type</label>
                        <select name="match_type" class="form-select form-select-sm"><option value="ip_cidr">IP / CIDR</option><option value="hostname_suffix">Hostname Suffix</option></select>
                    </div>
                    <div class="col-md-3"><label class="form-label">Pattern</label><input type="text" name="match_pattern" class="form-control form-control-sm ts-mono" required placeholder="198.51.100.0/24"></div>
                    <div class="col-md-2"><button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Add</button></div>
                </form>
            <?php endif; ?>
            <div class="ts-table-wrap">
                <table class="ts-table">
                    <thead><tr><th>Label</th><th>Type</th><th>Pattern</th></tr></thead>
                    <tbody>
                    <?php foreach ($relays as $rl): ?>
                        <tr><td class="small fw-semibold"><?= $view->e($rl['label']) ?></td><td class="ts-mono small"><?= $view->e($rl['match_type']) ?></td><td class="ts-mono small"><?= $view->e($rl['match_pattern']) ?></td></tr>
                    <?php endforeach; ?>
                    <?php if ($relays === []): ?>
                        <tr><td colspan="3" class="ts-muted small text-center">No custom trusted relays configured yet.</td></tr>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="col-lg-6">
        <div class="ts-card h-100">
            <div class="ts-card-header"><h2 class="ts-card-title">Organization Classification Taxonomy</h2></div>
            <?php if ($auth->hasPermission('settings.manage')): ?>
                <form method="post" action="/envelopex/enterprise/taxonomy" class="row g-2 mb-3 align-items-end">
                    <?= $view->csrfField() ?>
                    <div class="col-md-4"><label class="form-label">Code</label><input type="text" name="code" class="form-control form-control-sm ts-mono" required placeholder="vendor_compromise"></div>
                    <div class="col-md-6"><label class="form-label">Label</label><input type="text" name="label" class="form-control form-control-sm" required placeholder="Supply Chain / Vendor Compromise"></div>
                    <div class="col-md-2"><button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Save</button></div>
                </form>
            <?php endif; ?>
            <div class="ts-table-wrap ts-table-scroll-sm">
                <table class="ts-table">
                    <thead><tr><th>Code</th><th>Label</th><th>Scope</th></tr></thead>
                    <tbody>
                    <?php foreach ($taxonomy as $tx): ?>
                        <tr>
                            <td class="ts-mono small"><?= $view->e($tx['code']) ?></td>
                            <td class="small"><?= $view->e($tx['label']) ?></td>
                            <td class="small"><?= !empty($tx['is_system']) ? 'System' : 'Organization Custom' ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<div class="ts-card mb-4">
    <div class="ts-card-header"><h2 class="ts-card-title">Employee Phishing Reporting Portal &amp; Reporter Feedback</h2></div>
    <div class="row g-4">
        <div class="col-lg-5">
            <form method="post" action="/envelopex/report-phishing" enctype="multipart/form-data" data-ts-submit-lock="1">
                <?= $view->csrfField() ?>
                <div class="mb-2"><label class="form-label">Reporter Email</label><input type="email" name="reporter_email" class="form-control form-control-sm" value="<?= $view->e($auth->email) ?>" required></div>
                <div class="mb-2"><label class="form-label">Reporter Notes</label><input type="text" name="reporter_notes" class="form-control form-control-sm" placeholder="Suspected credential lure sent to finance..."></div>
                <div class="mb-2"><label class="form-label">Reported .eml File</label><input type="file" name="eml_file" class="form-control form-control-sm" accept=".eml,.txt"></div>
                <div class="mb-2"><label class="form-label">Or Raw MIME Message</label><textarea name="raw_mime" rows="2" class="form-control ts-mono"></textarea></div>
                <button type="submit" class="btn btn-primary btn-sm">Submit Employee Report (Auto-Create Case)</button>
            </form>
        </div>
        <div class="col-lg-7">
            <div class="ts-table-wrap ts-table-scroll-sm">
                <table class="ts-table">
                    <thead><tr><th>Reporter</th><th>Case</th><th>Notification Status</th><th class="text-end">Update Reporter</th></tr></thead>
                    <tbody>
                    <?php foreach ($reporterSubmissions as $rs): ?>
                        <tr>
                            <td>
                                <div class="ts-mono small"><?= $view->e($rs['reporter_email']) ?></div>
                                <div class="ts-subtle ts-fs-xs"><?= $view->e($rs['subject'] ?? 'Pending parse') ?></div>
                            </td>
                            <td class="ts-mono small"><?= !empty($rs['case_key']) ? $view->e($rs['case_key']) : '—' ?></td>
                            <td><?= $view->component('badge', ['type' => 'status', 'value' => (string) $rs['notification_status']]) ?></td>
                            <td class="text-end">
                                <form method="post" action="/envelopex/enterprise/reporter/<?= $view->e($rs['reporter_uid']) ?>/notify" class="d-inline-flex gap-1">
                                    <?= $view->csrfField() ?>
                                    <select name="notification_status" class="form-select form-select-sm ts-select-auto" aria-label="Reporter status">
                                        <?php foreach ($reporterStatuses as $sk => $sl): ?>
                                            <option value="<?= $view->e($sk) ?>" <?= ($rs['notification_status'] === $sk) ? 'selected' : '' ?>><?= $view->e($sl) ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                    <button type="submit" class="btn btn-secondary btn-xs">Notify</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<div class="row g-4">
    <div class="col-lg-6">
        <div class="ts-card h-100">
            <div class="ts-card-header"><h2 class="ts-card-title">Enterprise Connectors (M365 Graph / Google Workspace / SSO-SAML)</h2></div>
            <?php if ($auth->hasPermission('enrichment.configure')): ?>
                <form method="post" action="/envelopex/enterprise/connectors" class="row g-2 mb-3">
                    <?= $view->csrfField() ?>
                    <div class="col-md-6">
                        <label class="form-label">Connector Type</label>
                        <select name="connector_type" class="form-select form-select-sm">
                            <?php foreach ($connectorTypes as $ck => $cl): ?>
                                <option value="<?= $view->e($ck) ?>"><?= $view->e($cl) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="col-md-6"><label class="form-label">Display Name</label><input type="text" name="display_name" class="form-control form-control-sm" required placeholder="Primary Phishing Mailbox"></div>
                    <div class="col-md-6"><label class="form-label">Tenant / Entity ID</label><input type="text" name="tenant_identifier" class="form-control form-control-sm ts-mono"></div>
                    <div class="col-md-6"><label class="form-label">Target Mailbox UPN</label><input type="text" name="target_mailbox" class="form-control form-control-sm ts-mono" placeholder="phishing@corp.example"></div>
                    <div class="col-md-8"><label class="form-label">OAuth Bearer / Secret Token (Encrypted at rest)</label><input type="password" name="secret_token" class="form-control form-control-sm ts-mono"></div>
                    <div class="col-md-4 d-flex align-items-end gap-2">
                        <label class="form-check-label small"><input type="checkbox" name="enabled" value="1" class="form-check-input me-1" checked>Enable</label>
                        <button type="submit" class="btn btn-primary btn-sm flex-grow-1 justify-content-center">Save</button>
                    </div>
                </form>
            <?php endif; ?>
            <div class="ts-table-wrap">
                <table class="ts-table">
                    <thead><tr><th>Connector</th><th>Status</th><th>Last Sync / Error</th><th class="text-end">Actions</th></tr></thead>
                    <tbody>
                    <?php foreach ($connectors as $cn): ?>
                        <tr>
                            <td>
                                <div class="fw-semibold small"><?= $view->e($cn['display_name']) ?></div>
                                <div class="ts-mono ts-fs-xs ts-subtle"><?= $view->e($cn['connector_type']) ?> · <?= $view->e($cn['target_mailbox'] ?? '—') ?></div>
                            </td>
                            <td><?= $view->component('badge', ['type' => 'status', 'value' => ((int) $cn['enabled'] === 1) ? 'active' : 'disabled']) ?></td>
                            <td class="small ts-muted"><?= $view->e($cn['last_error'] ?: ($cn['last_sync_at'] ?? 'Ready')) ?></td>
                            <td class="text-end">
                                <form method="post" action="/envelopex/enterprise/connectors/<?= $view->e($cn['connector_uid']) ?>/revoke" class="d-inline">
                                    <?= $view->csrfField() ?>
                                    <button type="submit" class="btn btn-outline-danger btn-xs">Revoke</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="col-lg-6">
        <div class="ts-card h-100">
            <div class="ts-card-header"><h2 class="ts-card-title">Signed Automation Webhooks &amp; Delivery History</h2></div>
            <?php if ($auth->hasPermission('settings.manage')): ?>
                <form method="post" action="/envelopex/enterprise/webhooks" class="row g-2 mb-3">
                    <?= $view->csrfField() ?>
                    <div class="col-md-4"><label class="form-label">Name</label><input type="text" name="name" class="form-control form-control-sm" required placeholder="SOAR Alert Hook"></div>
                    <div class="col-md-8"><label class="form-label">HTTPS Webhook URL (SSRF-validated)</label><input type="url" name="target_url" class="form-control form-control-sm ts-mono" required placeholder="https://soar.example.org/hooks/envelopex"></div>
                    <div class="col-md-8"><label class="form-label">HMAC Signing Secret (min 12 chars)</label><input type="password" name="signing_secret" class="form-control form-control-sm ts-mono" required minlength="12"></div>
                    <div class="col-md-4 d-flex align-items-end"><button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Register Webhook</button></div>
                </form>
            <?php endif; ?>
            <div class="ts-table-wrap ts-table-scroll-sm">
                <table class="ts-table">
                    <thead><tr><th>Webhook</th><th>Event</th><th>Status</th><th>HTTP</th></tr></thead>
                    <tbody>
                    <?php foreach ($deliveries as $dl): ?>
                        <tr>
                            <td class="small fw-semibold"><?= $view->e($dl['webhook_name']) ?></td>
                            <td class="ts-mono small"><?= $view->e($dl['event_type']) ?></td>
                            <td><?= $view->component('badge', ['type' => 'status', 'value' => (string) $dl['status']]) ?></td>
                            <td class="ts-num small"><?= $view->e((string) ($dl['http_status'] ?? '—')) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>
