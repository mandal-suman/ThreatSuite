<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $submissions */
/** @var int $total */
/** @var int $page */
/** @var int $limit */
/** @var array<string, string> $filters */
/** @var list<array<string, mixed>> $cases */
/** @var list<array<string, mixed>> $existingArtifacts */
/** @var list<array<string, mixed>> $analysts */
/** @var list<array<string, mixed>> $taxonomy */
/** @var int $selectedCaseId */
/** @var string|null $success */
/** @var string|null $error */

$actionsHtml = '<a href="/envelopex/enterprise" class="btn btn-secondary btn-sm"><i data-lucide="sliders-horizontal" width="15" height="15" aria-hidden="true"></i><span>Enterprise, Trust Relays &amp; Reporting</span></a>';
?>
<?= $view->component('page_header', [
    'title' => 'EnvelopeX — Phishing Email Investigation & Forensics',
    'subtitle' => 'Quarantine .eml files, batch uploads, raw RFC 5322 headers, MIME source, or existing vault evidence without executing active content.',
    'actionsHtml' => $actionsHtml,
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<?php if ($auth->hasPermission('analysis.run')): ?>
    <form method="post" action="/envelopex/analyze" enctype="multipart/form-data" class="ts-card mb-4" data-ts-submit-lock="1" data-loading-label="Quarantining &amp; Analyzing...">
        <?= $view->csrfField() ?>
        <div class="ts-card-header">
            <h2 class="ts-card-title">
                <i data-lucide="upload" width="15" height="15" aria-hidden="true"></i>
                <span>Ingest Email Evidence</span>
            </h2>
            <label class="form-check-label small d-inline-flex align-items-center gap-2">
                <input type="checkbox" name="enable_live_dns" value="1" class="form-check-input" checked>
                <span>Verify live SPF / DKIM / DMARC DNS policies</span>
            </label>
        </div>

        <div class="row g-3 mb-3">
            <div class="col-md-5">
                <label for="exCaseId" class="form-label">Target Investigation Case <span class="ts-subtle">(Required)</span></label>
                <select id="exCaseId" name="case_id" class="form-select form-select-sm" required>
                    <option value="">Select a case...</option>
                    <?php foreach ($cases as $c): ?>
                        <option value="<?= (int) $c['id'] ?>" <?= ($selectedCaseId === (int) $c['id']) ? 'selected' : '' ?>>
                            <?= $view->e($c['case_key']) ?> — <?= $view->e($c['title']) ?>
                        </option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="col-md-7">
                <label for="exExistingArt" class="form-label">Or Submit Existing Evidence Vault Artifact</label>
                <select id="exExistingArt" name="existing_artifact_uid" class="form-select form-select-sm ts-mono">
                    <option value="">None — upload new email or paste source below</option>
                    <?php foreach ($existingArtifacts as $ea): ?>
                        <option value="<?= $view->e($ea['artifact_uid']) ?>">
                            [<?= $view->e($ea['case_key']) ?>] <?= $view->e($ea['original_filename']) ?> (<?= $view->e($view->formatBytes((int) $ea['file_size'])) ?>)
                        </option>
                    <?php endforeach; ?>
                </select>
            </div>
        </div>

        <div class="ts-dropzone mb-3" data-ts-dropzone="exEmlFiles">
            <div class="ts-dropzone-status small fw-semibold mb-2">Drag &amp; drop .eml files here or browse below (single or multiple allowed).</div>
            <input type="file" id="exEmlFiles" name="eml_files[]" class="form-control form-control-sm" accept=".eml,.txt" multiple>
        </div>

        <div class="row g-3">
            <div class="col-lg-6">
                <label for="exRawHeaders" class="form-label">Or Paste Raw RFC 5322 Headers</label>
                <textarea id="exRawHeaders" name="raw_headers" rows="4" class="form-control ts-mono" placeholder="From: Security &lt;alert@example.com&gt;&#10;Received: from mail.example.com (198.51.100.10) by mx.org..."></textarea>
            </div>
            <div class="col-lg-6">
                <label for="exRawMime" class="form-label">Or Paste Full Raw MIME Message Source</label>
                <textarea id="exRawMime" name="raw_mime" rows="4" class="form-control ts-mono" placeholder="Complete MIME message with headers, boundaries, HTML/text parts, or Base64 attachments..."></textarea>
            </div>
        </div>

        <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mt-3">
            <span class="small ts-subtle">Quarantined outside webroot · SHA-256 immutable · Untrusted HTML isolated · External vendors never queried automatically.</span>
            <button type="submit" class="btn btn-primary btn-sm">Quarantine &amp; Analyze</button>
        </div>
    </form>
<?php endif; ?>

<form method="get" action="/envelopex" class="ts-card mb-4">
    <div class="ts-card-header">
        <h2 class="ts-card-title">
            <i data-lucide="search" width="15" height="15" aria-hidden="true"></i>
            <span>Submission History &amp; Forensic Search (<?= $total ?> records)</span>
        </h2>
        <a href="/envelopex" class="btn btn-secondary btn-xs">Reset Filters</a>
    </div>
    <div class="row g-2 align-items-end">
        <div class="col-md-3">
            <label for="exSearchQ" class="form-label">Keyword / URL / Subject / Case</label>
            <input id="exSearchQ" type="text" name="q" class="form-control form-control-sm ts-mono" value="<?= $view->e($filters['q'] ?? '') ?>" placeholder="Subject, URL, SHA-256, TS-2026...">
        </div>
        <div class="col-md-2">
            <label for="exSearchSender" class="form-label">Sender</label>
            <input id="exSearchSender" type="text" name="sender" class="form-control form-control-sm ts-mono" value="<?= $view->e($filters['sender'] ?? '') ?>">
        </div>
        <div class="col-md-2">
            <label for="exSearchDomain" class="form-label">Domain</label>
            <input id="exSearchDomain" type="text" name="domain" class="form-control form-control-sm ts-mono" value="<?= $view->e($filters['domain'] ?? '') ?>">
        </div>
        <div class="col-md-2">
            <label for="exSearchIp" class="form-label">Relay IP</label>
            <input id="exSearchIp" type="text" name="ip" class="form-control form-control-sm ts-mono" value="<?= $view->e($filters['ip'] ?? '') ?>">
        </div>
        <div class="col-md-3">
            <label for="exSearchHash" class="form-label">EML or Attachment Hash</label>
            <input id="exSearchHash" type="text" name="hash" class="form-control form-control-sm ts-mono" value="<?= $view->e($filters['hash'] ?? '') ?>">
        </div>
        <div class="col-md-2">
            <label for="exSearchVerdict" class="form-label">Verdict</label>
            <select id="exSearchVerdict" name="verdict" class="form-select form-select-sm">
                <option value="">All verdicts</option>
                <?php foreach (\ThreatSuite\Modules\EnvelopeX\ClassificationService::VERDICTS as $v): ?>
                    <option value="<?= $v ?>" <?= (($filters['verdict'] ?? '') === $v) ? 'selected' : '' ?>><?= ucfirst($v) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label for="exSearchSev" class="form-label">Severity</label>
            <select id="exSearchSev" name="severity" class="form-select form-select-sm">
                <option value="">All severities</option>
                <?php foreach (\ThreatSuite\Modules\EnvelopeX\ClassificationService::SEVERITIES as $sv): ?>
                    <option value="<?= $sv ?>" <?= (($filters['severity'] ?? '') === $sv) ? 'selected' : '' ?>><?= ucfirst($sv) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label for="exSearchClass" class="form-label">Classification</label>
            <select id="exSearchClass" name="classification" class="form-select form-select-sm">
                <option value="">All classes</option>
                <?php foreach ($taxonomy as $tax): ?>
                    <option value="<?= $view->e($tax['code']) ?>" <?= (($filters['classification'] ?? '') === $tax['code']) ? 'selected' : '' ?>><?= $view->e($tax['label']) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label for="exSearchSource" class="form-label">Source</label>
            <select id="exSearchSource" name="source_type" class="form-select form-select-sm">
                <option value="">All sources</option>
                <?php foreach (['eml_upload', 'raw_headers', 'raw_mime', 'existing_artifact', 'reporter_portal', 'connector_m365', 'connector_gsuite'] as $st): ?>
                    <option value="<?= $st ?>" <?= (($filters['source_type'] ?? '') === $st) ? 'selected' : '' ?>><?= ucwords(str_replace('_', ' ', $st)) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label for="exSearchAnalyst" class="form-label">Analyst</label>
            <select id="exSearchAnalyst" name="analyst_id" class="form-select form-select-sm">
                <option value="">Any analyst</option>
                <?php foreach ($analysts as $an): ?>
                    <option value="<?= (int) $an['id'] ?>" <?= ((string) ($filters['analyst_id'] ?? '') === (string) $an['id']) ? 'selected' : '' ?>><?= $view->e($an['full_name']) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Search Inventory</button>
        </div>
    </div>
</form>

<div class="ts-card">
    <div class="ts-card-header"><h2 class="ts-card-title">EnvelopeX Submission Inventory</h2></div>
    <?php if ($submissions === []): ?>
        <?= $view->component('empty_state', [
            'title' => 'No EnvelopeX submissions match the filter',
            'message' => 'Upload .eml files, paste raw headers/MIME source, or adjust your search query above.',
            'icon' => 'mail',
        ]) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead>
                    <tr>
                        <th>Subject &amp; File</th>
                        <th>Case</th>
                        <th>Sender / Domain</th>
                        <th>Risk</th>
                        <th>Verdict</th>
                        <th>Signals</th>
                        <th>Analyst</th>
                        <th>Submitted</th>
                        <th class="text-end">Workbench</th>
                    </tr>
                </thead>
                <tbody>
                <?php foreach ($submissions as $s): ?>
                    <tr>
                        <td>
                            <a href="/envelopex/<?= $view->e($s['submission_uid']) ?>" class="fw-semibold"><?= $view->e($s['subject'] ?: $s['original_filename']) ?></a>
                            <div class="ts-subtle ts-fs-xs ts-mono">
                                <?= $view->e($s['original_filename']) ?> · <?= $view->e($s['source_type']) ?>
                                <?php if (!empty($s['is_duplicate'])): ?>
                                    <span class="ts-pill ts-status-pending ms-1">Duplicate SHA-256</span>
                                <?php endif; ?>
                            </div>
                        </td>
                        <td><a href="/cases/<?= (int) $s['case_id'] ?>" class="ts-mono small"><?= $view->e($s['case_key']) ?></a></td>
                        <td>
                            <div class="ts-mono small"><?= $view->e($s['from_address'] ?? '—') ?></div>
                            <div class="ts-subtle ts-fs-xs ts-mono"><?= $view->e($s['sender_domain'] ?? '—') ?></div>
                        </td>
                        <td>
                            <div class="d-flex align-items-center gap-1">
                                <span class="ts-num fw-semibold"><?= (int) $s['risk_score'] ?>/100</span>
                                <?= $view->component('badge', ['type' => 'severity', 'value' => (string) $s['severity']]) ?>
                            </div>
                        </td>
                        <td>
                            <?= $view->component('badge', ['type' => 'verdict', 'value' => (string) $s['verdict']]) ?>
                            <div class="ts-subtle ts-fs-xs mt-1"><?= $view->e(ucwords(str_replace('_', ' ', (string) ($s['classification_code'] ?: $s['resolution_status'])))) ?></div>
                        </td>
                        <td class="ts-num small">
                            <?= (int) $s['url_count'] ?> URLs · <?= (int) $s['attachment_count'] ?> Atts · <?= (int) $s['high_findings_count'] ?> High
                        </td>
                        <td class="small"><?= $view->e($s['assigned_analyst_name'] ?? 'Unassigned') ?></td>
                        <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $s['created_at'], $auth->organizationTimezone)) ?></td>
                        <td class="text-end"><a href="/envelopex/<?= $view->e($s['submission_uid']) ?>" class="btn btn-secondary btn-xs">Investigate</a></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>

        <?= $view->component('pagination', [
            'page' => $page,
            'total' => $total,
            'limit' => $limit,
            'basePath' => '/envelopex',
            'queryParams' => $filters,
        ]) ?>
    <?php endif; ?>
</div>
