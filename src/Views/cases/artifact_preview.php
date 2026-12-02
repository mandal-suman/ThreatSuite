<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, mixed> $artifact */
/** @var string $previewText */
/** @var bool $truncated */
/** @var list<array<string, mixed>> $custodyEvents */
/** @var string|null $success */
/** @var string|null $error */

$uid = (string) $artifact['artifact_uid'];
$actions = '';
if ($auth->hasPermission('artifacts.verify')) {
    $actions .= '<form method="post" action="/evidence/' . $view->e($uid) . '/verify" class="d-inline">'
        . $view->csrfField()
        . '<button type="submit" class="btn btn-secondary btn-sm"><i data-lucide="refresh-cw" width="15" height="15" aria-hidden="true"></i><span>Verify SHA-256</span></button></form>';
}
if ($auth->hasPermission('artifacts.download')) {
    $actions .= '<a href="/evidence/' . $view->e($uid) . '/download" class="btn btn-primary btn-sm"><i data-lucide="download" width="15" height="15" aria-hidden="true"></i><span>Download Raw</span></a>';
}
?>
<?= $view->component('page_header', [
    'title' => (string) $artifact['original_filename'],
    'subtitle' => 'Quarantined Artifact · Case ' . $artifact['case_key'] . ' · Detected MIME: ' . $artifact['mime_type_detected'],
    'actionsHtml' => $actions,
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<div class="row g-4">
    <div class="col-lg-8">
        <div class="ts-card mb-4">
            <div class="ts-card-header">
                <h2 class="ts-card-title">Safe Escaped Evidence Preview</h2>
                <button type="button" class="btn btn-secondary btn-sm" data-copy-target="tsEvidencePreview">
                    <span class="ts-copy-label">Copy Text</span>
                </button>
            </div>
            <p class="ts-subtle small mb-2">Rendered strictly as escaped plain text inside ThreatSuite. Active HTML, scripts, and attachments are never executed.</p>
            <?php if ($truncated): ?>
                <?= $view->component('alert_banner', ['type' => 'warning', 'message' => 'Preview truncated at 256 KB for safe display. Download the verified raw artifact to inspect full contents offline.']) ?>
            <?php endif; ?>
            <pre id="tsEvidencePreview" class="ts-code-viewer mb-0"><?= $view->e($previewText) ?></pre>
        </div>
    </div>

    <div class="col-lg-4">
        <div class="ts-card mb-3">
            <div class="ts-card-header">
                <h2 class="ts-card-title">Integrity &amp; Provenance</h2>
                <?= $view->component('badge', ['type' => 'integrity', 'value' => (string) $artifact['integrity_status']]) ?>
            </div>
            <dl class="row g-2 small mb-0">
                <dt class="col-4 ts-subtle">Artifact UID</dt>
                <dd class="col-8 ts-mono mb-1"><?= $view->e($uid) ?></dd>
                <dt class="col-4 ts-subtle">SHA-256</dt>
                <dd class="col-8 ts-mono mb-1" id="artifactSha"><?= $view->e($artifact['sha256_hash']) ?></dd>
                <dt class="col-4 ts-subtle">Size</dt>
                <dd class="col-8 ts-num mb-1"><?= $view->e($view->formatBytes((int) $artifact['file_size'])) ?></dd>
                <dt class="col-4 ts-subtle">Uploaded By</dt>
                <dd class="col-8 mb-1"><?= $view->e($artifact['uploader_name']) ?></dd>
                <dt class="col-4 ts-subtle">Ingested</dt>
                <dd class="col-8 ts-num mb-1"><?= $view->e($view->formatTime((string) $artifact['ingested_at'], $auth->organizationTimezone)) ?></dd>
                <dt class="col-4 ts-subtle">Last Verified</dt>
                <dd class="col-8 ts-num mb-1"><?= $view->e($view->formatTime((string) $artifact['last_verified_at'], $auth->organizationTimezone)) ?></dd>
                <dt class="col-4 ts-subtle">Legal Hold</dt>
                <dd class="col-8 mb-0"><?= ((int) $artifact['legal_hold'] === 1) ? 'Active' : 'None' ?></dd>
            </dl>
            <?php if ($auth->hasPermission('artifacts.hold')): ?>
                <hr class="my-3">
                <form method="post" action="/evidence/<?= $view->e($uid) ?>/hold">
                    <?= $view->csrfField() ?>
                    <input type="hidden" name="hold" value="<?= ((int) $artifact['legal_hold'] === 1) ? '0' : '1' ?>">
                    <button type="submit" class="btn btn-secondary btn-sm w-100 justify-content-center">
                        <?= ((int) $artifact['legal_hold'] === 1) ? 'Release Legal Hold' : 'Apply Legal Hold' ?>
                    </button>
                </form>
            <?php endif; ?>
        </div>

        <div class="ts-card">
            <div class="ts-card-header"><h2 class="ts-card-title">Chain of Custody</h2></div>
            <div class="d-flex flex-column gap-2 small">
                <?php foreach ($custodyEvents as $ce): ?>
                    <div class="border-bottom pb-2">
                        <div class="d-flex justify-content-between">
                            <span class="ts-mono fw-semibold"><?= $view->e($ce['event_type']) ?></span>
                            <span class="ts-num ts-subtle"><?= $view->e($view->formatTime((string) $ce['occurred_at'], $auth->organizationTimezone, 'm-d H:i:s')) ?></span>
                        </div>
                        <div class="ts-muted"><?= $view->e($ce['actor_name'] ?? 'System') ?></div>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
    </div>
</div>
