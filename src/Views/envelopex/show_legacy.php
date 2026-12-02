<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, mixed> $analysis */
/** @var array<string, mixed> $authSummary */
/** @var array<string, list<string>> $headers */
/** @var list<array<string, mixed>> $receivedHops */
/** @var list<array<string, mixed>> $urls */
/** @var list<array<string, mixed>> $attachments */
/** @var list<array<string, mixed>> $ips */
/** @var list<array<string, mixed>> $findings */
/** @var list<array<string, mixed>> $correlations */
/** @var string|null $success */
/** @var string|null $error */

$uid = (string) $analysis['analysis_uid'];
?>
<?= $view->component('page_header', [
    'title' => $analysis['subject'] ?: $analysis['original_filename'],
    'subtitle' => 'EnvelopeX Analysis · Case ' . $analysis['case_key'] . ' · Parser v' . $analysis['parser_version'] . ' · Artifact SHA-256: ' . substr((string) $analysis['sha256_hash'], 0, 16) . '…',
    'actionsHtml' => '<a href="/evidence/' . $view->e($analysis['artifact_uid']) . '" class="btn btn-secondary btn-sm">Inspect Raw Quarantined EML</a>',
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<div class="row g-4 mb-4">
    <div class="col-lg-7">
        <div class="ts-card h-100">
            <div class="ts-card-header"><h2 class="ts-card-title">Sender Identity &amp; Explainable Findings</h2></div>
            <dl class="row g-2 small mb-3">
                <dt class="col-3 ts-subtle">From</dt>
                <dd class="col-9 ts-mono mb-1"><?= $view->e($analysis['from_address'] ?? '—') ?></dd>
                <dt class="col-3 ts-subtle">Return-Path</dt>
                <dd class="col-9 ts-mono mb-1"><?= $view->e($analysis['return_path'] ?? '—') ?></dd>
                <dt class="col-3 ts-subtle">Reply-To</dt>
                <dd class="col-9 ts-mono mb-1"><?= $view->e($analysis['reply_to'] ?? '—') ?></dd>
                <dt class="col-3 ts-subtle">Message-ID</dt>
                <dd class="col-9 ts-mono mb-0"><?= $view->e($analysis['message_id'] ?? '—') ?></dd>
            </dl>

            <?php if ($findings === []): ?>
                <p class="ts-muted small mb-0">No heuristic sender, authentication, or link mismatch findings flagged.</p>
            <?php else: ?>
                <div class="d-flex flex-column gap-2">
                    <?php foreach ($findings as $f): ?>
                        <div class="p-2 rounded border">
                            <div class="d-flex align-items-center gap-2 mb-1">
                                <?= $view->component('badge', ['type' => 'severity', 'value' => (string) $f['severity']]) ?>
                                <span class="fw-semibold small"><?= $view->e($f['title']) ?></span>
                            </div>
                            <div class="small ts-muted"><?= $view->e($f['explanation']) ?></div>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </div>
    </div>

    <div class="col-lg-5">
        <div class="ts-card h-100">
            <div class="ts-card-header"><h2 class="ts-card-title">Authentication Outcomes (Header-Claimed)</h2></div>
            <?php foreach (['spf' => 'SPF', 'dkim' => 'DKIM', 'dmarc' => 'DMARC'] as $k => $lbl): ?>
                <?php $item = $authSummary[$k] ?? ['verdict' => 'none', 'trust_note' => '']; ?>
                <div class="mb-3 pb-2 border-bottom">
                    <div class="d-flex justify-content-between align-items-center">
                        <span class="fw-semibold small"><?= $lbl ?></span>
                        <?= $view->component('badge', ['type' => 'status', 'value' => (string) ($item['verdict'] ?? 'none')]) ?>
                    </div>
                    <?php if (!empty($item['domain'])): ?>
                        <div class="small ts-mono ts-muted mt-1">Domain: <?= $view->e($item['domain']) ?> (Aligned: <?= $item['aligned_with_from'] === true ? 'Yes' : ($item['aligned_with_from'] === false ? 'No' : 'Unknown') ?>)</div>
                    <?php endif; ?>
                    <div class="ts-subtle ts-fs-xs mt-1"><?= $view->e($item['trust_note'] ?? '') ?></div>
                </div>
            <?php endforeach; ?>
        </div>
    </div>
</div>

<?php if ($auth->hasPermission('iocs.create') && ($urls !== [] || $ips !== [] || $attachments !== [] || !empty($analysis['sender_domain']))): ?>
    <form method="post" action="/envelopex/<?= $view->e($uid) ?>/promote" class="ts-card mb-4">
        <?= $view->csrfField() ?>
        <div class="ts-card-header">
            <h2 class="ts-card-title">Extracted Indicators (Promote Selected to IOCVault)</h2>
            <button type="submit" class="btn btn-primary btn-sm">Record Selected in IOCVault</button>
        </div>
        <div class="row g-2 small">
            <?php if (!empty($analysis['sender_domain'])): ?>
                <div class="col-md-4">
                    <label class="d-flex align-items-center gap-2 p-2 border rounded">
                        <input type="checkbox" name="indicators[]" value="<?= $view->e(json_encode(['type' => 'domain', 'value' => $analysis['sender_domain'], 'context' => 'EnvelopeX From domain'])) ?>">
                        <span class="ts-mono"><?= $view->e($analysis['sender_domain']) ?> (From domain)</span>
                    </label>
                </div>
            <?php endif; ?>
            <?php foreach ($ips as $ipItem): ?>
                <div class="col-md-4">
                    <label class="d-flex align-items-center gap-2 p-2 border rounded">
                        <input type="checkbox" name="indicators[]" value="<?= $view->e(json_encode(['type' => str_contains($ipItem['ip'], ':') ? 'ipv6' : 'ipv4', 'value' => $ipItem['ip'], 'context' => $ipItem['source']])) ?>">
                        <span class="ts-mono"><?= $view->e($ipItem['ip']) ?> <?= $ipItem['is_private_or_reserved'] ? '(Private)' : '' ?></span>
                    </label>
                </div>
            <?php endforeach; ?>
            <?php foreach ($urls as $u): ?>
                <div class="col-md-6">
                    <label class="d-flex align-items-center gap-2 p-2 border rounded">
                        <input type="checkbox" name="indicators[]" value="<?= $view->e(json_encode(['type' => 'url', 'value' => $u['url'], 'context' => $u['extracted_from']])) ?>">
                        <span class="ts-mono text-truncate"><?= $view->e($u['url']) ?></span>
                    </label>
                </div>
            <?php endforeach; ?>
            <?php foreach ($attachments as $att): ?>
                <div class="col-md-6">
                    <label class="d-flex align-items-center gap-2 p-2 border rounded">
                        <input type="checkbox" name="indicators[]" value="<?= $view->e(json_encode(['type' => 'sha256', 'value' => $att['sha256'], 'context' => 'Attachment: ' . $att['filename']])) ?>">
                        <span class="ts-mono text-truncate"><?= $view->e($att['filename']) ?> (<?= $view->e(substr((string) $att['sha256'], 0, 16)) ?>…)</span>
                    </label>
                </div>
            <?php endforeach; ?>
        </div>
    </form>
<?php endif; ?>

<div class="row g-4 mb-4">
    <div class="col-lg-6">
        <div class="ts-card">
            <div class="ts-card-header"><h2 class="ts-card-title">Extracted URLs (<?= count($urls) ?>)</h2></div>
            <?php if ($urls === []): ?>
                <p class="ts-muted small mb-0">No HTTP/HTTPS links extracted from message parts.</p>
            <?php else: ?>
                <div class="ts-table-wrap">
                    <table class="ts-table">
                        <thead><tr><th>Destination URL &amp; Anchor Text</th><th>Source</th><th>Signals</th></tr></thead>
                        <tbody>
                        <?php foreach ($urls as $u): ?>
                            <tr>
                                <td>
                                    <div class="ts-mono small text-break"><?= $view->e($u['url']) ?></div>
                                    <div class="ts-subtle small">Anchor: <?= $view->e($u['anchor_text']) ?></div>
                                </td>
                                <td class="small"><?= $view->e($u['extracted_from']) ?></td>
                                <td class="small">
                                    <?= $u['signals'] !== [] ? $view->e(implode(', ', $u['signals'])) : '—' ?>
                                    <div class="mt-1 d-flex gap-1">
                                        <a href="/urlscope?case_id=<?= (int) $analysis['case_id'] ?>&amp;url=<?= rawurlencode((string) $u['url']) ?>" class="btn btn-secondary btn-xs">URLScope</a>
                                        <?php if (!empty($u['domain'])): ?>
                                            <a href="/dnsscope?case_id=<?= (int) $analysis['case_id'] ?>&amp;target=<?= rawurlencode((string) $u['domain']) ?>" class="btn btn-secondary btn-xs">DNSScope</a>
                                        <?php endif; ?>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </div>

    <div class="col-lg-6">
        <div class="ts-card">
            <div class="ts-card-header"><h2 class="ts-card-title">Attachments Inventory (<?= count($attachments) ?>)</h2></div>
            <?php if ($attachments === []): ?>
                <p class="ts-muted small mb-0">No MIME attachments present.</p>
            <?php else: ?>
                <div class="ts-table-wrap">
                    <table class="ts-table">
                        <thead><tr><th>Filename</th><th>Declared Type</th><th class="text-end">Size</th><th>SHA-256</th></tr></thead>
                        <tbody>
                        <?php foreach ($attachments as $att): ?>
                            <tr>
                                <td class="ts-mono small"><?= $view->e($att['filename']) ?></td>
                                <td class="small ts-muted"><?= $view->e($att['mime_type']) ?></td>
                                <td class="text-end ts-num small"><?= $view->e($view->formatBytes((int) $att['size_bytes'])) ?></td>
                                <td class="ts-mono small"><?= $view->e(substr((string) $att['sha256'], 0, 16)) ?>…</td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>

<div class="ts-card mb-4">
    <div class="ts-card-header"><h2 class="ts-card-title">Received Relay Chain (<?= count($receivedHops) ?> hops)</h2></div>
    <div class="ts-table-wrap">
        <table class="ts-table">
            <thead><tr><th>Hop</th><th>From</th><th>By</th><th>IPs</th><th>Time (UTC)</th></tr></thead>
            <tbody>
            <?php foreach ($receivedHops as $h): ?>
                <tr>
                    <td class="ts-num small">#<?= (int) $h['hop_index'] ?> (order <?= (int) $h['chronological_order'] ?>)</td>
                    <td class="ts-mono small"><?= $view->e($h['from_host'] ?? '—') ?></td>
                    <td class="ts-mono small"><?= $view->e($h['by_host'] ?? '—') ?></td>
                    <td class="ts-mono small"><?= $view->e(implode(', ', $h['ips'] ?? []) ?: '—') ?></td>
                    <td class="ts-num small"><?= $view->e($h['timestamp_utc'] ?? ($h['timestamp_raw'] ?? '—')) ?> <?= !empty($h['clock_skew_warning']) ? '(Skew warning)' : '' ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<div class="ts-card">
    <div class="ts-card-header"><h2 class="ts-card-title">All Parsed RFC 5322 Headers</h2></div>
    <div class="ts-code-viewer"><?php foreach ($headers as $name => $vals): foreach ($vals as $v): echo $view->e(strtoupper($name) . ': ' . $v) . "\n"; endforeach; endforeach; ?></div>
</div>
