<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, mixed> $analysis */
/** @var array<string, mixed> $summary */
/** @var list<array<string, mixed>> $detections */
/** @var list<array<string, mixed>> $extractedIndicators */
/** @var list<array<string, mixed>> $sampleErrors */
/** @var list<array<string, mixed>> $events */
/** @var int $totalEvents */
/** @var int $page */
/** @var int $limit */
/** @var array<string, string> $filters */
/** @var string|null $regexError */
/** @var string|null $success */
/** @var string|null $error */

$uid = (string) $analysis['analysis_uid'];
$totalPages = max(1, (int) ceil($totalEvents / $limit));
?>
<?= $view->component('page_header', [
    'title' => 'LogSleuth — ' . $analysis['original_filename'],
    'subtitle' => 'Case ' . $analysis['case_key'] . ' · Format: ' . $analysis['parser_format'] . ' · Source TZ: ' . $analysis['assumed_timezone'] . ' · Parsed ' . (int) $analysis['parsed_lines'] . '/' . (int) $analysis['total_lines'] . ' lines',
    'actionsHtml' => '<a href="/evidence/' . $view->e($analysis['artifact_uid']) . '" class="btn btn-secondary btn-sm">Inspect Quarantined Log</a>',
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>
<?php if (!empty($regexError)): ?>
    <?= $view->component('alert_banner', ['type' => 'warning', 'message' => $regexError]) ?>
<?php endif; ?>

<div class="row g-3 mb-4">
    <div class="col-md-3"><div class="ts-card"><div class="small ts-subtle">Total Lines</div><div class="ts-kpi-value"><?= (int) $analysis['total_lines'] ?></div></div></div>
    <div class="col-md-3"><div class="ts-card"><div class="small ts-subtle">Parsed Events</div><div class="ts-kpi-value text-success"><?= (int) $analysis['parsed_lines'] ?></div></div></div>
    <div class="col-md-3"><div class="ts-card"><div class="small ts-subtle">Skipped / Unmatched</div><div class="ts-kpi-value <?= ((int) $analysis['skipped_lines'] > 0) ? 'text-warning' : '' ?>"><?= (int) $analysis['skipped_lines'] ?></div></div></div>
    <div class="col-md-3"><div class="ts-card"><div class="small ts-subtle">Rule Detections</div><div class="ts-kpi-value"><?= count($detections) ?></div></div></div>
</div>

<?php if ($detections !== []): ?>
    <div class="ts-card mb-4">
        <div class="ts-card-header"><h2 class="ts-card-title">Rule Detections (Transparent Thresholds &amp; Line References)</h2></div>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead><tr><th>Rule</th><th>Severity</th><th>Subject</th><th class="text-end">Matches</th><th>Threshold &amp; Window</th><th>Sample Lines</th></tr></thead>
                <tbody>
                <?php foreach ($detections as $d): ?>
                    <tr>
                        <td>
                            <div class="ts-mono small fw-semibold"><?= $view->e($d['rule']) ?></div>
                            <div class="small ts-muted"><?= $view->e($d['explanation']) ?></div>
                        </td>
                        <td><?= $view->component('badge', ['type' => 'severity', 'value' => (string) $d['severity']]) ?></td>
                        <td class="ts-mono small"><?= $view->e($d['subject']) ?></td>
                        <td class="text-end ts-num small"><?= (int) $d['match_count'] ?></td>
                        <td class="small ts-muted"><?= $view->e($d['threshold']) ?></td>
                        <td class="ts-mono small"><?= $view->e(implode(', ', $d['sample_lines'] ?? [])) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
<?php endif; ?>

<div class="row g-4 mb-4">
    <div class="col-lg-6">
        <div class="ts-card h-100">
            <div class="ts-card-header"><h2 class="ts-card-title">Top Source IPs &amp; Accounts</h2></div>
            <div class="row g-3 small">
                <div class="col-md-6">
                    <div class="ts-subtle mb-1">Top Source IPs</div>
                    <?php foreach (array_slice($summary['top_source_ips'] ?? [], 0, 8, true) as $ip => $cnt): ?>
                        <div class="d-flex justify-content-between border-bottom py-1">
                            <span class="ts-mono"><?= $view->e($ip) ?></span>
                            <span class="ts-num"><?= (int) $cnt ?></span>
                        </div>
                    <?php endforeach; ?>
                </div>
                <div class="col-md-6">
                    <div class="ts-subtle mb-1">Top Usernames / Paths</div>
                    <?php foreach (array_slice($summary['top_usernames'] ?? [], 0, 5, true) as $usr => $cnt): ?>
                        <div class="d-flex justify-content-between border-bottom py-1">
                            <span class="ts-mono"><?= $view->e($usr) ?></span>
                            <span class="ts-num"><?= (int) $cnt ?></span>
                        </div>
                    <?php endforeach; ?>
                    <?php foreach (array_slice($summary['top_paths'] ?? [], 0, 5, true) as $p => $cnt): ?>
                        <div class="d-flex justify-content-between border-bottom py-1">
                            <span class="ts-mono text-truncate ts-truncate-180"><?= $view->e($p) ?></span>
                            <span class="ts-num"><?= (int) $cnt ?></span>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>
        </div>
    </div>

    <div class="col-lg-6">
        <?php if ($auth->hasPermission('iocs.create') && $extractedIndicators !== []): ?>
            <form method="post" action="/logsleuth/<?= $view->e($uid) ?>/promote" class="ts-card h-100">
                <?= $view->csrfField() ?>
                <div class="ts-card-header">
                    <h2 class="ts-card-title">Extracted Candidate IPs (<?= count($extractedIndicators) ?>)</h2>
                    <button type="submit" class="btn btn-primary btn-sm">Promote Selected to IOCVault</button>
                </div>
                <div class="row g-2 small ts-scroll-box-sm">
                    <?php foreach ($extractedIndicators as $ind): ?>
                        <div class="col-md-6">
                            <label class="d-flex align-items-center justify-content-between p-2 border rounded">
                                <span class="d-flex align-items-center gap-2">
                                    <input type="checkbox" name="ips[]" value="<?= $view->e($ind['value']) ?>">
                                    <span class="ts-mono"><?= $view->e($ind['value']) ?></span>
                                    <a href="/dnsscope?case_id=<?= (int) $analysis['case_id'] ?>&amp;target=<?= rawurlencode((string) $ind['value']) ?>" class="small text-decoration-none" title="Pivot PTR lookup in DNSScope">PTR</a>
                                </span>
                                <span class="ts-subtle ts-num"><?= (int) $ind['count'] ?>x<?= !empty($ind['is_private_or_reserved']) ? ' (Priv)' : '' ?></span>
                            </label>
                        </div>
                    <?php endforeach; ?>
                </div>
            </form>
        <?php endif; ?>
    </div>
</div>

<form method="get" action="/logsleuth/<?= $view->e($uid) ?>" class="ts-card mb-3">
    <div class="row g-2 align-items-end">
        <div class="col-md-2">
            <label class="form-label">Source IP</label>
            <input type="text" name="source_ip" class="form-control form-control-sm ts-mono" value="<?= $view->e($filters['source_ip'] ?? '') ?>">
        </div>
        <div class="col-md-2">
            <label class="form-label">Username</label>
            <input type="text" name="username" class="form-control form-control-sm" value="<?= $view->e($filters['username'] ?? '') ?>">
        </div>
        <div class="col-md-2">
            <label class="form-label">HTTP Status / Outcome</label>
            <input type="text" name="http_status" class="form-control form-control-sm" value="<?= $view->e($filters['http_status'] ?? '') ?>" placeholder="404, 401...">
        </div>
        <div class="col-md-2">
            <label class="form-label">Literal Search</label>
            <input type="text" name="q" class="form-control form-control-sm" value="<?= $view->e($filters['q'] ?? '') ?>">
        </div>
        <div class="col-md-2">
            <label class="form-label">Bounded Regex (Advanced)</label>
            <input type="text" name="regex" class="form-control form-control-sm ts-mono" maxlength="150" value="<?= $view->e($filters['regex'] ?? '') ?>" placeholder="Failed|Invalid">
        </div>
        <div class="col-md-2 d-flex gap-2">
            <button type="submit" class="btn btn-primary btn-sm flex-grow-1 justify-content-center">Filter</button>
            <a href="/logsleuth/<?= $view->e($uid) ?>" class="btn btn-secondary btn-sm">Clear</a>
        </div>
    </div>
</form>

<div class="ts-table-wrap mb-3">
    <table class="ts-table">
        <thead>
            <tr><th>Line #</th><th>UTC Timestamp</th><th>Source IP</th><th>Identity / Method</th><th>Outcome / Status</th><th>Raw Log Line</th></tr>
        </thead>
        <tbody>
        <?php foreach ($events as $ev): ?>
            <tr>
                <td class="ts-num small ts-subtle"><?= (int) $ev['line_number'] ?></td>
                <td class="ts-num small"><?= $view->e($ev['occurred_at_utc'] ?? ($ev['raw_timestamp'] ?? '—')) ?></td>
                <td class="ts-mono small"><?= $view->e($ev['source_ip'] ?? '—') ?></td>
                <td class="ts-mono small"><?= $view->e($ev['username'] ?? ($ev['http_method'] ? $ev['http_method'] . ' ' . $ev['uri_path'] : '—')) ?></td>
                <td class="small"><?= $view->e($ev['http_status'] ? (string) $ev['http_status'] : ($ev['outcome'] ?? '—')) ?></td>
                <td class="ts-mono small text-break"><?= $view->e($ev['raw_line']) ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>

<?php if ($totalPages > 1): ?>
    <nav aria-label="Log events pagination" class="d-flex justify-content-between align-items-center mb-4">
        <span class="small ts-subtle">Page <?= $page ?> of <?= $totalPages ?> (<?= $totalEvents ?> matching events)</span>
        <div class="d-flex gap-2">
            <?php if ($page > 1): ?>
                <a class="btn btn-secondary btn-sm" href="?<?= http_build_query(array_merge($filters, ['page' => $page - 1])) ?>">Previous</a>
            <?php endif; ?>
            <?php if ($page < $totalPages): ?>
                <a class="btn btn-secondary btn-sm" href="?<?= http_build_query(array_merge($filters, ['page' => $page + 1])) ?>">Next</a>
            <?php endif; ?>
        </div>
    </nav>
<?php endif; ?>

<?php if ($sampleErrors !== []): ?>
    <div class="ts-card">
        <div class="ts-card-header"><h2 class="ts-card-title text-warning">Skipped / Unmatched Line Samples</h2></div>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead><tr><th>Line #</th><th>Reason</th><th>Raw Snippet</th></tr></thead>
                <tbody>
                <?php foreach ($sampleErrors as $se): ?>
                    <tr>
                        <td class="ts-num small"><?= (int) $se['line_number'] ?></td>
                        <td class="small ts-muted"><?= $view->e($se['reason']) ?></td>
                        <td class="ts-mono small"><?= $view->e($se['raw_snippet']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
<?php endif; ?>
