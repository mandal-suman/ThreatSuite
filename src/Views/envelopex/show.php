<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, mixed> $sub */
/** @var array<string, list<array<string, mixed>>> $bundle */
/** @var string $activeTab */
/** @var array<string, mixed> $bodyAnalysis */
/** @var string $rawSourcePreview */
/** @var list<array<string, mixed>> $correlations */
/** @var list<array<string, mixed>> $localIocMatches */
/** @var list<array<string, mixed>> $enabledProviders */
/** @var array<string, mixed> $riskAssessment */
/** @var list<array<string, mixed>> $relatedSubmissions */
/** @var list<array<string, mixed>> $analysts */
/** @var list<array<string, mixed>> $cases */
/** @var list<array<string, mixed>> $taxonomy */
/** @var string|null $success */
/** @var string|null $error */

$uid = (string) $sub['submission_uid'];
$headers = $bundle['headers'] ?? [];
$hops = $bundle['hops'] ?? [];
$authRows = $bundle['auth'] ?? [];
$parts = $bundle['parts'] ?? [];
$urls = $bundle['urls'] ?? [];
$attachments = $bundle['attachments'] ?? [];
$findings = $bundle['findings'] ?? [];
$flagged = $bundle['flagged'] ?? [];
$enrichments = $bundle['enrichments'] ?? [];
$verdicts = $bundle['verdicts'] ?? [];
$notes = $bundle['notes'] ?? [];
$tags = $bundle['tags'] ?? [];
$events = $bundle['events'] ?? [];
$reports = $bundle['reports'] ?? [];
$jobs = $bundle['jobs'] ?? [];
$xHeaders = array_values(array_filter($headers, static fn (array $h): bool => !empty($h['is_x_header'])));

$actionsHtml = '<div class="d-flex flex-wrap gap-2">';
$actionsHtml .= '<a href="/evidence/' . $view->e($sub['artifact_uid']) . '" class="btn btn-secondary btn-sm">Raw Evidence Vault</a>';
if ($auth->hasPermission('analysis.run')) {
    $actionsHtml .= '<form method="post" action="/envelopex/' . $view->e($uid) . '/reprocess" class="d-inline">'
        . $view->csrfField()
        . '<button type="submit" class="btn btn-secondary btn-sm"><i data-lucide="refresh-cw" width="14" height="14" aria-hidden="true"></i><span>Reprocess</span></button></form>';
}
if ($auth->hasPermission('reports.generate')) {
    $actionsHtml .= '<form method="post" action="/envelopex/' . $view->e($uid) . '/report" class="d-inline">'
        . $view->csrfField()
        . '<button type="submit" class="btn btn-primary btn-sm"><i data-lucide="file-bar-chart-2" width="14" height="14" aria-hidden="true"></i><span>Generate Forensic Report</span></button></form>';
}
$actionsHtml .= '</div>';
?>

<?= $view->component('page_header', [
    'title' => (string) ($sub['subject'] ?: $sub['original_filename']),
    'subtitle' => "Case {$sub['case_key']} · Parser v{$sub['parser_version']} · SHA-256: " . substr((string) $sub['sha256_hash'], 0, 16) . "… · Risk Score: {$riskAssessment['total_score']}/100",
    'actionsHtml' => $actionsHtml,
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>
<?php if (!empty($sub['is_duplicate']) && !empty($sub['duplicate_of_uid'])): ?>
    <?= $view->component('alert_banner', ['type' => 'info', 'message' => 'Duplicate SHA-256 email source detected. Original submission UID: ' . $sub['duplicate_of_uid']]) ?>
<?php endif; ?>

<div class="d-flex flex-wrap align-items-center gap-2 mb-3">
    <?= $view->component('badge', ['type' => 'verdict', 'value' => (string) $sub['verdict']]) ?>
    <?= $view->component('badge', ['type' => 'severity', 'value' => (string) $sub['severity']]) ?>
    <?= $view->component('badge', ['type' => 'status', 'value' => (string) $sub['resolution_status']]) ?>
    <span class="ts-pill ts-status-neutral">Risk: <strong class="ts-num ms-1"><?= (int) $riskAssessment['total_score'] ?>/100</strong></span>
    <?php if (!empty($sub['classification_code'])): ?>
        <span class="ts-pill ts-status-neutral"><?= $view->e(ucwords(str_replace('_', ' ', (string) $sub['classification_code']))) ?></span>
    <?php endif; ?>
    <span class="ts-subtle small ms-auto">Assigned: <strong><?= $view->e($sub['assigned_analyst_name'] ?? 'Unassigned') ?></strong></span>
</div>

<ul class="nav nav-tabs ts-nav-tabs-dense mb-4">
    <?php foreach ([
        'overview' => '1. Overview',
        'headers' => '2. Headers (' . count($headers) . ')',
        'received' => '3. Received Lines (' . count($hops) . ')',
        'xheaders' => '4. X-Headers (' . count($xHeaders) . ')',
        'security' => '5. Security (' . count($authRows) . ')',
        'body' => '6. Email Body',
        'urls' => '7. Message URLs (' . count($urls) . ')',
        'attachments' => '8. Attachments (' . count($attachments) . ')',
        'intel' => '9. Threat Intel (' . (count($localIocMatches) + count($enrichments)) . ')',
        'resolution' => '10. Resolution',
        'history' => '11. History (' . count($events) . ')',
    ] as $tabKey => $tabLabel): ?>
        <li class="nav-item">
            <a class="nav-link <?= $activeTab === $tabKey ? 'active' : '' ?>" href="/envelopex/<?= $view->e($uid) ?>?tab=<?= $tabKey ?>"><?= $view->e($tabLabel) ?></a>
        </li>
    <?php endforeach; ?>
</ul>

<?php if ($activeTab === 'overview'): ?>
    <div class="row g-3 mb-4">
        <div class="col-lg-6">
            <div class="ts-card h-100">
                <div class="ts-card-header"><h2 class="ts-card-title">Envelope &amp; Sender Identity</h2></div>
                <dl class="row g-2 small mb-0">
                    <dt class="col-4 ts-subtle">From Display</dt><dd class="col-8 mb-1"><?= $view->e($sub['from_display_name'] ?? '—') ?></dd>
                    <dt class="col-4 ts-subtle">From Address</dt><dd class="col-8 ts-mono mb-1"><?= $view->e($sub['from_address'] ?? '—') ?></dd>
                    <dt class="col-4 ts-subtle">Sender Header</dt><dd class="col-8 ts-mono mb-1"><?= $view->e($sub['sender_header_address'] ?? '—') ?></dd>
                    <dt class="col-4 ts-subtle">Return-Path</dt><dd class="col-8 ts-mono mb-1"><?= $view->e($sub['return_path'] ?? '—') ?></dd>
                    <dt class="col-4 ts-subtle">Reply-To</dt><dd class="col-8 ts-mono mb-1"><?= $view->e($sub['reply_to'] ?? '—') ?></dd>
                    <dt class="col-4 ts-subtle">To / CC</dt><dd class="col-8 ts-mono mb-1"><?= $view->e($sub['to_addresses'] ?? '—') ?><?= !empty($sub['cc_addresses']) ? (' | CC: ' . $view->e($sub['cc_addresses'])) : '' ?></dd>
                    <dt class="col-4 ts-subtle">Message-ID</dt><dd class="col-8 ts-mono mb-1"><?= $view->e($sub['message_id'] ?? '—') ?></dd>
                    <dt class="col-4 ts-subtle">Date (UTC)</dt><dd class="col-8 ts-num mb-0"><?= $view->e($sub['message_date_utc'] ?? '—') ?></dd>
                </dl>
            </div>
        </div>
        <div class="col-lg-6">
            <div class="ts-card h-100">
                <div class="ts-card-header">
                    <h2 class="ts-card-title">Explainable Risk Score Breakdown</h2>
                    <span class="ts-num fw-semibold"><?= (int) $riskAssessment['total_score'] ?> / 100 (Advisory: <?= $view->e(ucfirst((string) $riskAssessment['advisory_severity'])) ?>)</span>
                </div>
                <p class="ts-subtle ts-fs-xs mb-2">Scores reflect traceable observations only; analyst verdict &amp; final classification remain human-controlled.</p>
                <div class="d-flex flex-column gap-2 small">
                    <?php foreach ($riskAssessment['breakdown'] as $cat => $bucket): ?>
                        <?php if ((int) $bucket['points'] > 0): ?>
                            <div class="p-2 rounded border">
                                <div class="d-flex justify-content-between fw-semibold mb-1">
                                    <span><?= $view->e(ucwords(str_replace('_', ' ', (string) $cat))) ?></span>
                                    <span class="ts-num">+<?= (int) $bucket['points'] ?> pts</span>
                                </div>
                                <div class="ts-muted ts-fs-xs"><?= $view->e(implode(' · ', $bucket['reasons'])) ?></div>
                            </div>
                        <?php endif; ?>
                    <?php endforeach; ?>
                    <?php if ((int) $riskAssessment['total_score'] === 0): ?>
                        <p class="ts-muted small mb-0">No automated risk points triggered during local parsing.</p>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>

    <div class="ts-card mb-4">
        <div class="ts-card-header"><h2 class="ts-card-title">Analytical Findings (<?= count($findings) ?>)</h2></div>
        <?php if ($findings === []): ?>
            <p class="ts-muted small mb-0">No heuristic, spoofing, authentication, body, URL, or attachment findings triggered.</p>
        <?php else: ?>
            <div class="ts-table-wrap">
                <table class="ts-table">
                    <thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Source / Observed</th><th class="text-end">Pts</th></tr></thead>
                    <tbody>
                    <?php foreach ($findings as $f): ?>
                        <tr>
                            <td><?= $view->component('badge', ['type' => 'severity', 'value' => (string) $f['severity']]) ?></td>
                            <td class="small ts-mono"><?= $view->e($f['category']) ?></td>
                            <td>
                                <div class="fw-semibold small"><?= $view->e($f['title']) ?></div>
                                <div class="ts-muted small"><?= $view->e($f['explanation']) ?></div>
                            </td>
                            <td class="ts-mono small"><?= $view->e($f['source_location']) ?><?= !empty($f['observed_value']) ? (' · ' . $view->e($f['observed_value'])) : '' ?></td>
                            <td class="text-end ts-num small">+<?= (int) $f['risk_points'] ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>

    <?php if ($relatedSubmissions !== []): ?>
        <div class="ts-card">
            <div class="ts-card-header"><h2 class="ts-card-title">Related Organization Submissions</h2></div>
            <div class="ts-table-wrap">
                <table class="ts-table">
                    <thead><tr><th>Subject</th><th>From</th><th>Case</th><th>Verdict</th><th>Created</th></tr></thead>
                    <tbody>
                    <?php foreach ($relatedSubmissions as $rs): ?>
                        <tr>
                            <td><a href="/envelopex/<?= $view->e($rs['submission_uid']) ?>"><?= $view->e($rs['subject'] ?: $rs['submission_uid']) ?></a></td>
                            <td class="ts-mono small"><?= $view->e($rs['from_address'] ?? '—') ?></td>
                            <td class="ts-mono small"><?= $view->e($rs['case_key']) ?></td>
                            <td><?= $view->component('badge', ['type' => 'verdict', 'value' => (string) $rs['verdict']]) ?></td>
                            <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $rs['created_at'], $auth->organizationTimezone)) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endif; ?>

<?php elseif ($activeTab === 'headers'): ?>
    <div class="ts-card">
        <div class="ts-card-header">
            <h2 class="ts-card-title">RFC 5322 Headers — Decoded vs Raw Side-by-Side</h2>
            <input type="search" class="form-control form-control-sm ts-select-auto" placeholder="Filter headers..." data-ts-filter-table="tsHeadersTable" aria-label="Filter headers">
        </div>
        <div class="ts-table-wrap">
            <table class="ts-table" id="tsHeadersTable">
                <thead><tr><th>#</th><th>Header</th><th>Decoded Value</th><th>Raw Original Value</th><th>Flags</th></tr></thead>
                <tbody>
                <?php foreach ($headers as $h): ?>
                    <tr>
                        <td class="ts-num small"><?= (int) $h['header_order'] ?></td>
                        <td class="ts-mono small fw-semibold"><?= $view->e($h['header_name']) ?></td>
                        <td class="ts-mono small text-break"><?= $view->e($h['decoded_value'] ?? $h['raw_value']) ?></td>
                        <td class="ts-mono small ts-muted text-break"><?= $view->e($h['raw_value']) ?></td>
                        <td class="small">
                            <?php if (!empty($h['is_malformed'])): ?>
                                <?= $view->component('badge', ['type' => 'severity', 'value' => 'medium']) ?>
                            <?php endif; ?>
                            <?php if (!empty($h['is_x_header'])): ?>
                                <span class="ts-pill ts-status-neutral">X-Header</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>

<?php elseif ($activeTab === 'received'): ?>
    <div class="ts-card mb-3">
        <div class="ts-card-header">
            <h2 class="ts-card-title">SMTP Relay Chain Timeline (Chronological Earliest → Receiving MTA)</h2>
            <a href="/envelopex/enterprise" class="small">Configure Trusted Mail Infrastructure</a>
        </div>
        <p class="small ts-muted mb-3">Received headers outside your trusted perimeter are attacker-controllable. Always inspect hop trust assessment before attributing origin.</p>
        <?php if ($hops === []): ?>
            <p class="ts-muted small mb-0">No Received headers found in submitted message source.</p>
        <?php else: ?>
            <div class="ts-table-wrap">
                <table class="ts-table">
                    <thead><tr><th>Seq</th><th>From Host → By Host</th><th>Sending IP</th><th>Protocol / TLS</th><th>Timestamp (UTC)</th><th>Trust Assessment</th><th class="text-end">Pivot</th></tr></thead>
                    <tbody>
                    <?php foreach ($hops as $hp): ?>
                        <tr>
                            <td class="ts-num small">#<?= (int) $hp['chronological_order'] ?> (hdr <?= (int) $hp['hop_index'] ?>)</td>
                            <td class="ts-mono small">
                                <?= $view->e($hp['from_host'] ?? '—') ?> &rarr; <?= $view->e($hp['by_host'] ?? '—') ?>
                                <div class="ts-subtle ts-fs-xs text-truncate ts-truncate-260" title="<?= $view->e($hp['raw_header']) ?>"><?= $view->e($hp['raw_header']) ?></div>
                            </td>
                            <td class="ts-mono small">
                                <?= $view->e($hp['sending_ip'] ?? '—') ?>
                                <?= !empty($hp['is_private_ip']) ? '<span class="ts-pill ts-status-pending ms-1">Private</span>' : '' ?>
                            </td>
                            <td class="ts-mono small"><?= $view->e($hp['protocol'] ?? '—') ?><?= !empty($hp['tls_info']) ? (' · ' . $view->e($hp['tls_info'])) : '' ?></td>
                            <td class="ts-num small">
                                <?= $view->e($hp['timestamp_utc'] ?? ($hp['timestamp_raw'] ?? '—')) ?>
                                <?= $hp['delay_seconds'] !== null ? ('<div class="ts-subtle ts-fs-xs">Δ ' . (int) $hp['delay_seconds'] . 's</div>') : '' ?>
                                <?= !empty($hp['clock_skew_warning']) ? '<span class="ts-pill ts-sev-medium">Clock Skew</span>' : '' ?>
                            </td>
                            <td class="small">
                                <?= $view->component('badge', ['type' => 'status', 'value' => (string) $hp['trust_level']]) ?>
                                <div class="ts-subtle ts-fs-xs mt-1"><?= $view->e($hp['trust_reason'] ?? '') ?></div>
                            </td>
                            <td class="text-end">
                                <?php if (!empty($hp['sending_ip']) && empty($hp['is_private_ip'])): ?>
                                    <a href="/dnsscope?case_id=<?= (int) $sub['case_id'] ?>&amp;target=<?= rawurlencode((string) $hp['sending_ip']) ?>" class="btn btn-secondary btn-xs">PTR</a>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>

<?php elseif ($activeTab === 'xheaders'): ?>
    <div class="ts-card">
        <div class="ts-card-header">
            <h2 class="ts-card-title">X-Headers Investigation (<?= count($xHeaders) ?>)</h2>
            <input type="search" class="form-control form-control-sm ts-select-auto" placeholder="Filter X-Headers..." data-ts-filter-table="tsXHeadersTable" aria-label="Filter X-Headers">
        </div>
        <?php if ($xHeaders === []): ?>
            <p class="ts-muted small mb-0">No extended X-Headers present.</p>
        <?php else: ?>
            <div class="ts-table-wrap">
                <table class="ts-table" id="tsXHeadersTable">
                    <thead><tr><th>Header Name</th><th>Category</th><th>Provider Hint</th><th>Value</th><th>Assessment</th></tr></thead>
                    <tbody>
                    <?php foreach ($xHeaders as $xh): ?>
                        <tr>
                            <td class="ts-mono small fw-semibold"><?= $view->e($xh['header_name']) ?></td>
                            <td class="ts-mono small"><?= $view->e($xh['x_category'] ?? 'custom_unclassified') ?></td>
                            <td class="small"><?= $view->e($xh['provider_hint'] ?? 'Unknown') ?></td>
                            <td class="ts-mono small text-break"><?= $view->e($xh['decoded_value'] ?? $xh['raw_value']) ?></td>
                            <td class="small">
                                <?php if (!empty($xh['is_suspicious'])): ?>
                                    <?= $view->component('badge', ['type' => 'severity', 'value' => 'medium']) ?>
                                    <div class="ts-muted ts-fs-xs mt-1"><?= $view->e($xh['suspicion_reason']) ?></div>
                                <?php else: ?>
                                    <span class="ts-subtle small">Preserved</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>

<?php elseif ($activeTab === 'security'): ?>
    <div class="row g-3">
        <?php foreach ($authRows as $ar): ?>
            <div class="col-md-6">
                <div class="ts-card h-100">
                    <div class="ts-card-header">
                        <h2 class="ts-card-title"><?= $view->e(strtoupper((string) $ar['mechanism'])) ?><?= !empty($ar['selector']) ? (' (' . $view->e($ar['selector']) . ')') : '' ?></h2>
                        <?= $view->component('badge', ['type' => 'disposition', 'value' => (string) $ar['verdict']]) ?>
                    </div>
                    <dl class="row g-2 small mb-2">
                        <dt class="col-4 ts-subtle">Evaluated Domain</dt><dd class="col-8 ts-mono mb-1"><?= $view->e($ar['evaluated_domain'] ?? '—') ?></dd>
                        <dt class="col-4 ts-subtle">Alignment</dt><dd class="col-8 ts-mono mb-1"><?= $view->e(ucwords(str_replace('_', ' ', (string) $ar['alignment_status']))) ?></dd>
                        <dt class="col-4 ts-subtle">Evidence Source</dt><dd class="col-8 ts-mono mb-1"><?= $view->e($ar['evidence_source']) ?></dd>
                        <dt class="col-4 ts-subtle">Verified (UTC)</dt><dd class="col-8 ts-num mb-0"><?= $view->e($ar['verified_at']) ?></dd>
                    </dl>
                    <p class="small mb-2"><?= $view->e($ar['explanation']) ?></p>
                    <?php if (!empty($ar['policy_raw'])): ?>
                        <div class="ts-code-viewer"><?= $view->e($ar['policy_raw']) ?></div>
                    <?php endif; ?>
                </div>
            </div>
        <?php endforeach; ?>
    </div>

<?php elseif ($activeTab === 'body'): ?>
    <div class="row g-3 mb-4">
        <div class="col-lg-6">
            <div class="ts-card h-100">
                <div class="ts-card-header"><h2 class="ts-card-title">1. Plaintext Body (<?= (int) $bodyAnalysis['plain_line_count'] ?> lines)</h2></div>
                <div class="ts-code-viewer"><?= $view->e($bodyAnalysis['plain_text'] !== '' ? $bodyAnalysis['plain_text'] : 'No text/plain MIME part present.') ?></div>
            </div>
        </div>
        <div class="col-lg-6">
            <div class="ts-card h-100">
                <div class="ts-card-header">
                    <h2 class="ts-card-title">2. Isolated Sandboxed HTML Preview</h2>
                    <span class="ts-subtle small">Scripts: <?= (int) $bodyAnalysis['script_tags_removed'] ?> stripped · Forms: <?= (int) $bodyAnalysis['form_count'] ?> disabled · Hidden: <?= (int) $bodyAnalysis['hidden_elements_count'] ?></span>
                </div>
                <p class="ts-subtle ts-fs-xs mb-2">Rendered in an isolated zero-script <code>&lt;iframe sandbox&gt;</code> origin. Active links are non-clickable and reveal full destination hrefs; remote images are blocked.</p>
                <iframe class="ts-sandbox-frame" sandbox src="/envelopex/<?= $view->e($uid) ?>/body-sandbox" title="Sandboxed isolated HTML email preview"></iframe>
                <?php if (!empty($bodyAnalysis['blocked_external_images'])): ?>
                    <div class="mt-2 small ts-muted">
                        <strong>Blocked External Images / Pixels:</strong>
                        <?php foreach ($bodyAnalysis['blocked_external_images'] as $imgUrl): ?>
                            <div class="ts-mono ts-fs-xs text-break"><?= $view->e($imgUrl) ?></div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </div>
        </div>
    </div>
    <div class="ts-card">
        <div class="ts-card-header">
            <h2 class="ts-card-title">3. Raw RFC 5322 Message Source (Quarantined Excerpt)</h2>
            <button type="button" class="btn btn-secondary btn-xs" data-copy-target="exRawSourceViewer"><span class="ts-copy-label">Copy Source</span></button>
        </div>
        <pre id="exRawSourceViewer" class="ts-code-viewer mb-0"><?= $view->e($rawSourcePreview !== '' ? $rawSourcePreview : 'Raw source unavailable.') ?></pre>
    </div>

<?php elseif ($activeTab === 'urls'): ?>
    <div class="ts-card">
        <div class="ts-card-header"><h2 class="ts-card-title">Extracted URLs &amp; Lexical Decomposition (<?= count($urls) ?>)</h2></div>
        <?php if ($urls === []): ?>
            <p class="ts-muted small mb-0">No URLs extracted from message bodies or MIME parts.</p>
        <?php else: ?>
            <div class="ts-table-wrap">
                <table class="ts-table">
                    <thead><tr><th>Redacted URL &amp; Anchor Text</th><th>Host / Domain</th><th>Signals</th><th class="text-end">Pivots</th></tr></thead>
                    <tbody>
                    <?php foreach ($urls as $u): ?>
                        <?php $sigs = json_decode((string) $u['signals_json'], true) ?: []; ?>
                        <tr>
                            <td>
                                <div class="ts-mono small text-break"><?= $view->e($u['redacted_url']) ?></div>
                                <?php if (!empty($u['anchor_text'])): ?>
                                    <div class="ts-subtle small">Anchor: <?= $view->e($u['anchor_text']) ?> · Source: <?= $view->e($u['source_location']) ?></div>
                                <?php endif; ?>
                            </td>
                            <td class="ts-mono small">
                                <?= $view->e($u['host']) ?>
                                <?= !empty($u['punycode_host']) ? ('<div class="ts-subtle ts-fs-xs">Punycode: ' . $view->e($u['punycode_host']) . '</div>') : '' ?>
                            </td>
                            <td class="small"><?= $sigs !== [] ? $view->e(implode(', ', $sigs)) : '—' ?></td>
                            <td class="text-end">
                                <div class="d-inline-flex gap-1">
                                    <a href="/urlscope?case_id=<?= (int) $sub['case_id'] ?>&amp;url=<?= rawurlencode((string) $u['original_url']) ?>" class="btn btn-secondary btn-xs">URLScope</a>
                                    <a href="/dnsscope?case_id=<?= (int) $sub['case_id'] ?>&amp;target=<?= rawurlencode((string) $u['host']) ?>" class="btn btn-secondary btn-xs">DNSScope</a>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>

<?php elseif ($activeTab === 'attachments'): ?>
    <div class="ts-card">
        <div class="ts-card-header"><h2 class="ts-card-title">Quarantined Attachments &amp; Static Forensics (<?= count($attachments) ?>)</h2></div>
        <?php if ($attachments === []): ?>
            <p class="ts-muted small mb-0">No MIME attachments present in this message.</p>
        <?php else: ?>
            <div class="d-flex flex-column gap-3">
                <?php foreach ($attachments as $att): ?>
                    <?php
                    $meta = json_decode((string) ($att['metadata_json'] ?? '{}'), true) ?: [];
                    $signals = json_decode((string) ($att['risk_signals_json'] ?? '[]'), true) ?: [];
                    $strings = json_decode((string) ($att['strings_preview_json'] ?? '[]'), true) ?: [];
                    ?>
                    <div class="p-3 rounded border">
                        <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2">
                            <div>
                                <span class="ts-mono fw-semibold"><?= $view->e($att['filename']) ?></span>
                                <span class="ts-subtle small ms-2"><?= $view->e($view->formatBytes((int) $att['size_bytes'])) ?> · Category: <?= $view->e($att['analysis_category'] ?? 'generic') ?></span>
                                <?php if (!empty($att['mime_mismatch'])): ?>
                                    <?= $view->component('badge', ['type' => 'severity', 'value' => 'high']) ?>
                                <?php endif; ?>
                            </div>
                            <?php if ($auth->hasPermission('artifacts.download') && !empty($att['quarantine_storage_key'])): ?>
                                <a href="/envelopex/attachment/<?= $view->e($att['attachment_uid']) ?>/download" class="btn btn-secondary btn-xs">Download Quarantined (.bin)</a>
                            <?php endif; ?>
                        </div>
                        <dl class="row g-1 small ts-mono mb-2">
                            <dt class="col-3 ts-subtle">Declared / Detected</dt><dd class="col-9"><?= $view->e($att['declared_mime_type']) ?> &rarr; <?= $view->e($att['detected_mime_type']) ?></dd>
                            <dt class="col-3 ts-subtle">SHA-256</dt><dd class="col-9"><?= $view->e($att['sha256_hash']) ?></dd>
                            <dt class="col-3 ts-subtle">SHA-1 / MD5</dt><dd class="col-9"><?= $view->e($att['sha1_hash']) ?> | <?= $view->e($att['md5_hash']) ?></dd>
                        </dl>
                        <?php if ($signals !== []): ?>
                            <div class="small mb-2"><strong>Static Signals:</strong> <?= $view->e(implode(', ', $signals)) ?></div>
                        <?php endif; ?>
                        <?php if ($meta !== []): ?>
                            <pre class="ts-code-viewer mb-0"><?= $view->e(json_encode(['metadata' => $meta, 'strings_sample' => array_slice($strings, 0, 12)], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) ?></pre>
                        <?php endif; ?>
                        <?php if ($auth->hasPermission('enrichment.run') && !empty($att['sha256_hash'])): ?>
                            <form method="post" action="/enrichment/lookup" class="mt-2 pt-2 border-top d-flex flex-wrap align-items-center gap-2">
                                <?= $view->csrfField() ?>
                                <input type="hidden" name="provider_key" value="circl_hashlookup">
                                <input type="hidden" name="indicator_type" value="sha256">
                                <input type="hidden" name="indicator_value" value="<?= $view->e($att['sha256_hash']) ?>">
                                <input type="hidden" name="case_id" value="<?= (int) $sub['case_id'] ?>">
                                <input type="hidden" name="redirect_to" value="/envelopex/<?= $view->e($sub['submission_uid']) ?>?tab=attachments">
                                <div class="form-check me-2">
                                    <input class="form-check-input" type="checkbox" name="confirm_external" value="1" id="confirmCircl<?= (int) $att['id'] ?>" required>
                                    <label class="form-check-label small ts-subtle" for="confirmCircl<?= (int) $att['id'] ?>">Hash-only query to CIRCL Hashlookup (attachment bytes are never uploaded; match is reference context only)</label>
                                </div>
                                <button type="submit" class="btn btn-secondary btn-xs">Check CIRCL Hashlookup</button>
                            </form>
                        <?php endif; ?>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>
    </div>

<?php elseif ($activeTab === 'intel'): ?>
    <div class="row g-4">
        <div class="col-lg-6">
            <div class="ts-card mb-3">
                <div class="ts-card-header"><h2 class="ts-card-title">Local IOCVault Matches (<?= count($localIocMatches) ?>)</h2></div>
                <?php if ($localIocMatches === []): ?>
                    <p class="ts-muted small mb-0">No existing indicators matched local IOCVault records.</p>
                <?php else: ?>
                    <div class="ts-table-wrap">
                        <table class="ts-table">
                            <thead><tr><th>Indicator</th><th>Threat</th><th>Location</th></tr></thead>
                            <tbody>
                            <?php foreach ($localIocMatches as $im): ?>
                                <tr>
                                    <td class="ts-mono small"><a href="/iocs/<?= $view->e($im['ioc_uid']) ?>"><?= $view->e($im['normalized_value']) ?></a></td>
                                    <td><?= $view->component('badge', ['type' => 'severity', 'value' => $im['threat_level'] === 'info' ? 'informational' : (string) $im['threat_level']]) ?></td>
                                    <td class="small"><?= $view->e($im['matched_location']) ?></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </div>
        </div>
        <div class="col-lg-6">
            <?php if ($auth->hasPermission('enrichment.run') && $enabledProviders !== []): ?>
                <form method="post" action="/envelopex/<?= $view->e($uid) ?>/enrich" class="ts-card mb-3" data-ts-submit-lock="1">
                    <?= $view->csrfField() ?>
                    <div class="ts-card-header"><h2 class="ts-card-title">Explicit External Provider Lookup</h2></div>
                    <div class="row g-2 mb-2">
                        <div class="col-md-4">
                            <label for="enrProvider" class="form-label">Provider</label>
                            <select id="enrProvider" name="provider_key" class="form-select form-select-sm" required>
                                <?php foreach ($enabledProviders as $ep): ?>
                                    <option value="<?= $view->e($ep['provider_key']) ?>"><?= $view->e($ep['display_name']) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="col-md-3">
                            <label for="enrType" class="form-label">Type</label>
                            <select id="enrType" name="indicator_type" class="form-select form-select-sm">
                                <?php foreach (['ipv4', 'ipv6', 'domain', 'url', 'sha256', 'md5'] as $it): ?>
                                    <option value="<?= $it ?>"><?= strtoupper($it) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="col-md-5">
                            <label for="enrVal" class="form-label">Indicator Value (Never uploads EML/attachments)</label>
                            <input id="enrVal" type="text" name="indicator_value" class="form-control form-control-sm ts-mono" required placeholder="IP, domain, URL, or SHA-256 hash">
                        </div>
                    </div>
                    <label class="form-check-label small d-flex align-items-center gap-2 mb-2">
                        <input type="checkbox" name="confirm_external" value="1" class="form-check-input" required>
                        <span>Confirm sending only this single normalized indicator outside ThreatSuite.</span>
                    </label>
                    <button type="submit" class="btn btn-primary btn-sm">Run External Lookup</button>
                </form>
            <?php endif; ?>

            <div class="ts-card">
                <div class="ts-card-header"><h2 class="ts-card-title">Recorded External Enrichment Results</h2></div>
                <?php if ($enrichments === []): ?>
                    <p class="ts-muted small mb-0">No external lookups executed for this submission yet.</p>
                <?php else: ?>
                    <div class="ts-table-wrap">
                        <table class="ts-table">
                            <thead><tr><th>Provider</th><th>Indicator</th><th>Status</th><th>Summary</th></tr></thead>
                            <tbody>
                            <?php foreach ($enrichments as $en): ?>
                                <tr>
                                    <td class="small fw-semibold"><?= $view->e(strtoupper((string) $en['provider_key'])) ?></td>
                                    <td class="ts-mono small"><?= $view->e($en['normalized_value']) ?></td>
                                    <td><?= $view->component('badge', ['type' => 'status', 'value' => (string) $en['status']]) ?></td>
                                    <td class="small"><?= $view->e($en['summary_text']) ?></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </div>
        </div>
    </div>

<?php elseif ($activeTab === 'resolution'): ?>
    <div class="row g-4">
        <div class="col-lg-6">
            <form method="post" action="/envelopex/<?= $view->e($uid) ?>/verdict" class="ts-card mb-3" data-ts-submit-lock="1">
                <?= $view->csrfField() ?>
                <div class="ts-card-header"><h2 class="ts-card-title">Verdict, Classification &amp; Resolution</h2></div>
                <div class="row g-2 mb-2">
                    <div class="col-md-6">
                        <label for="resVerdict" class="form-label">Verdict</label>
                        <select id="resVerdict" name="verdict" class="form-select form-select-sm">
                            <?php foreach (\ThreatSuite\Modules\EnvelopeX\ClassificationService::VERDICTS as $v): ?>
                                <option value="<?= $v ?>" <?= ($sub['verdict'] === $v) ? 'selected' : '' ?>><?= ucfirst($v) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="col-md-6">
                        <label for="resClass" class="form-label">Classification</label>
                        <select id="resClass" name="classification_code" class="form-select form-select-sm">
                            <option value="">Unclassified</option>
                            <?php foreach ($taxonomy as $tx): ?>
                                <option value="<?= $view->e($tx['code']) ?>" <?= ($sub['classification_code'] === $tx['code']) ? 'selected' : '' ?>><?= $view->e($tx['label']) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="col-md-6">
                        <label for="resSev" class="form-label">Severity</label>
                        <select id="resSev" name="severity" class="form-select form-select-sm">
                            <?php foreach (\ThreatSuite\Modules\EnvelopeX\ClassificationService::SEVERITIES as $sv): ?>
                                <option value="<?= $sv ?>" <?= ($sub['severity'] === $sv) ? 'selected' : '' ?>><?= ucfirst($sv) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="col-md-6">
                        <label for="resState" class="form-label">Resolution State</label>
                        <select id="resState" name="resolution_status" class="form-select form-select-sm">
                            <?php foreach (\ThreatSuite\Modules\EnvelopeX\ClassificationService::RESOLUTION_STATES as $rs): ?>
                                <option value="<?= $rs ?>" <?= ($sub['resolution_status'] === $rs) ? 'selected' : '' ?>><?= ucwords(str_replace('_', ' ', $rs)) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                </div>
                <div class="mb-2">
                    <label for="resRationale" class="form-label">Analytical Rationale <span class="ts-subtle">(Required, preserved in audit trail)</span></label>
                    <textarea id="resRationale" name="rationale" rows="2" class="form-control form-control-sm" required minlength="8" placeholder="Explain evidence supporting verdict/classification..."></textarea>
                </div>
                <button type="submit" class="btn btn-primary btn-sm">Record Verdict &amp; Update Status</button>
            </form>

            <form method="post" action="/envelopex/<?= $view->e($uid) ?>/assign" class="ts-card mb-3">
                <?= $view->csrfField() ?>
                <div class="ts-card-header"><h2 class="ts-card-title">Analyst Assignment &amp; Tags</h2></div>
                <div class="d-flex gap-2 mb-2">
                    <select name="analyst_id" class="form-select form-select-sm" aria-label="Assigned analyst">
                        <option value="">Unassigned</option>
                        <?php foreach ($analysts as $an): ?>
                            <option value="<?= (int) $an['id'] ?>" <?= ((int) $sub['assigned_analyst_id'] === (int) $an['id']) ? 'selected' : '' ?>><?= $view->e($an['full_name']) ?></option>
                        <?php endforeach; ?>
                    </select>
                    <button type="submit" class="btn btn-secondary btn-sm">Assign</button>
                </div>
            </form>

            <form method="post" action="/envelopex/<?= $view->e($uid) ?>/tags" class="ts-card mb-3">
                <?= $view->csrfField() ?>
                <label for="exTags" class="form-label">Tags (Comma-separated)</label>
                <div class="d-flex gap-2">
                    <input id="exTags" type="text" name="tags" class="form-control form-control-sm ts-mono" value="<?= $view->e(implode(', ', array_column($tags, 'tag'))) ?>" placeholder="bec, invoice, executive_impersonation">
                    <button type="submit" class="btn btn-secondary btn-sm">Save Tags</button>
                </div>
            </form>
        </div>

        <div class="col-lg-6">
            <form method="post" action="/envelopex/<?= $view->e($uid) ?>/flag" class="ts-card mb-3" data-ts-submit-lock="1">
                <?= $view->csrfField() ?>
                <div class="ts-card-header"><h2 class="ts-card-title">Flag Indicator Artefact</h2></div>
                <div class="row g-2 mb-2">
                    <div class="col-md-4">
                        <select name="indicator_type" class="form-select form-select-sm" aria-label="Indicator type">
                            <?php foreach (['domain', 'url', 'email', 'ipv4', 'ipv6', 'sha256', 'md5'] as $t): ?>
                                <option value="<?= $t ?>"><?= strtoupper($t) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="col-md-8">
                        <input type="text" name="indicator_value" class="form-control form-control-sm ts-mono" required placeholder="Observed indicator value">
                    </div>
                    <div class="col-md-8">
                        <input type="text" name="reason" class="form-control form-control-sm" required placeholder="Reason / analytical evidence">
                    </div>
                    <div class="col-md-4">
                        <select name="severity" class="form-select form-select-sm" aria-label="Flag severity">
                            <?php foreach (['low', 'medium', 'high', 'critical'] as $sv): ?>
                                <option value="<?= $sv ?>"><?= ucfirst($sv) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                </div>
                <label class="form-check-label small d-flex align-items-center gap-2 mb-2">
                    <input type="checkbox" name="sync_iocvault" value="1" class="form-check-input" checked>
                    <span>Also record canonical indicator &amp; sighting in IOCVault</span>
                </label>
                <button type="submit" class="btn btn-secondary btn-sm">Flag Artefact</button>
            </form>

            <form method="post" action="/envelopex/<?= $view->e($uid) ?>/notes" class="ts-card mb-3">
                <?= $view->csrfField() ?>
                <div class="ts-card-header"><h2 class="ts-card-title">Analyst Investigation Notes (<?= count($notes) ?>)</h2></div>
                <textarea name="body" rows="2" class="form-control form-control-sm mb-2" required placeholder="Document analytical observations..."></textarea>
                <div class="d-flex justify-content-between align-items-center">
                    <select name="visibility" class="form-select form-select-sm ts-select-auto" aria-label="Note visibility">
                        <option value="internal">Internal analyst note</option>
                        <option value="report_visible">Report-visible note</option>
                    </select>
                    <button type="submit" class="btn btn-secondary btn-sm">Add Note</button>
                </div>
            </form>
        </div>
    </div>

    <?php if ($verdicts !== []): ?>
        <div class="ts-card mt-3">
            <div class="ts-card-header"><h2 class="ts-card-title">Verdict &amp; Resolution Audit History</h2></div>
            <div class="ts-table-wrap">
                <table class="ts-table">
                    <thead><tr><th>Time</th><th>Actor</th><th>Transition</th><th>Classification</th><th>Rationale</th></tr></thead>
                    <tbody>
                    <?php foreach ($verdicts as $vh): ?>
                        <tr>
                            <td class="ts-num small"><?= $view->e($view->formatTime((string) $vh['changed_at'], $auth->organizationTimezone)) ?></td>
                            <td class="small"><?= $view->e($vh['actor_name'] ?? 'Analyst') ?></td>
                            <td class="ts-mono small"><?= $view->e($vh['previous_verdict'] ?? '—') ?> &rarr; <?= $view->e($vh['new_verdict']) ?> (<?= $view->e($vh['resolution_status']) ?>)</td>
                            <td class="small"><?= $view->e($vh['new_classification'] ?? '—') ?></td>
                            <td class="small ts-muted"><?= $view->e($vh['rationale']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endif; ?>

<?php elseif ($activeTab === 'history'): ?>
    <div class="row g-4">
        <div class="col-lg-6">
            <div class="ts-card mb-3">
                <div class="ts-card-header"><h2 class="ts-card-title">Immutable Forensic Reports (<?= count($reports) ?>)</h2></div>
                <?php if ($reports === []): ?>
                    <p class="ts-muted small mb-0">No EnvelopeX report snapshots generated yet.</p>
                <?php else: ?>
                    <div class="ts-table-wrap">
                        <table class="ts-table">
                            <thead><tr><th>Version</th><th>SHA-256</th><th>Generated</th><th class="text-end">Export</th></tr></thead>
                            <tbody>
                            <?php foreach ($reports as $rep): ?>
                                <tr>
                                    <td class="ts-mono small">v<?= (int) $rep['version_number'] ?></td>
                                    <td class="ts-mono small"><?= $view->e(substr((string) $rep['sha256_hash'], 0, 16)) ?>…</td>
                                    <td class="ts-num small"><?= $view->e($view->formatTime((string) $rep['generated_at'], $auth->organizationTimezone)) ?></td>
                                    <td class="text-end">
                                        <a href="/envelopex/reports/<?= $view->e($rep['report_uid']) ?>/export?format=html" class="btn btn-secondary btn-xs">HTML</a>
                                        <a href="/envelopex/reports/<?= $view->e($rep['report_uid']) ?>/export?format=pdf" class="btn btn-primary btn-xs">PDF</a>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </div>
            <div class="ts-card">
                <div class="ts-card-header"><h2 class="ts-card-title">Processing Jobs (<?= count($jobs) ?>)</h2></div>
                <div class="ts-table-wrap">
                    <table class="ts-table">
                        <thead><tr><th>Type</th><th>Status</th><th>Attempts</th><th>Created</th></tr></thead>
                        <tbody>
                        <?php foreach ($jobs as $jb): ?>
                            <tr>
                                <td class="ts-mono small"><?= $view->e($jb['job_type']) ?></td>
                                <td><?= $view->component('badge', ['type' => 'status', 'value' => (string) $jb['status']]) ?></td>
                                <td class="ts-num small"><?= (int) $jb['attempts'] ?>/<?= (int) $jb['max_attempts'] ?></td>
                                <td class="ts-num small"><?= $view->e($view->formatTime((string) $jb['created_at'], $auth->organizationTimezone)) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
        <div class="col-lg-6">
            <div class="ts-card">
                <div class="ts-card-header"><h2 class="ts-card-title">Submission Processing &amp; Workflow Timeline</h2></div>
                <?php foreach ($events as $ev): ?>
                    <div class="ts-timeline-item">
                        <div class="d-flex justify-content-between small">
                            <span class="ts-mono fw-semibold"><?= $view->e($ev['event_type']) ?></span>
                            <span class="ts-num ts-subtle"><?= $view->e($view->formatTime((string) $ev['occurred_at'], $auth->organizationTimezone)) ?></span>
                        </div>
                        <div class="small"><?= $view->e($ev['summary']) ?></div>
                        <div class="ts-subtle ts-fs-xs">Actor: <?= $view->e($ev['actor_name'] ?? 'Pipeline') ?></div>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
    </div>
<?php endif; ?>
