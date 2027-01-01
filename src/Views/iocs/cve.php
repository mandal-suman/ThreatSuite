<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var string $cveId */
/** @var array<string, mixed>|null $epss */
/** @var array<string, mixed>|null $nvd */
/** @var string|null $error */
/** @var string|null $success */
?>
<?= $view->component('page_header', [
    'title' => 'CVE Context Lookup (FIRST EPSS & NIST NVD)',
    'subtitle' => 'On-demand vulnerability context only. NVD records do not prove the affected product exists in your environment; EPSS is not an IOC reputation score.',
]) ?>

<?php if (!empty($success)): ?><?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?><?php endif; ?>
<?php if (!empty($error)): ?><?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?><?php endif; ?>

<form method="post" action="/iocs/cve" class="ts-card mb-4">
    <?= $view->csrfField() ?>
    <div class="row g-2 align-items-end">
        <div class="col-md-4">
            <label for="cveInput" class="form-label">CVE Identifier</label>
            <input id="cveInput" type="text" name="cve_id" class="form-control form-control-sm ts-mono" value="<?= $view->e($cveId) ?>" placeholder="CVE-2021-44228" pattern="CVE-\d{4}-\d{4,}" required>
        </div>
        <div class="col-md-5">
            <div class="form-check">
                <input class="form-check-input" type="checkbox" name="confirm_external" value="1" id="confirmCveExt" required>
                <label class="form-check-label small ts-muted" for="confirmCveExt">
                    I confirm querying FIRST EPSS &amp; NIST NVD API 2.0 (no API key; NVD enforces 5 req / rolling 30s globally).
                </label>
            </div>
        </div>
        <div class="col-md-3">
            <button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Query CVE Context</button>
        </div>
    </div>
</form>

<div class="alert alert-info small mb-4" role="note">
    <strong>Mandatory NVD Notice:</strong> This product uses data from the NVD API but is not endorsed or certified by the NVD.
    EPSS data provided by FIRST (<a href="https://www.first.org/epss/" target="_blank" rel="noopener noreferrer">first.org/epss</a>).
</div>

<?php if ($epss !== null): ?>
    <div class="ts-card mb-3">
        <div class="ts-card-header"><h2 class="ts-card-title">FIRST EPSS Result — <?= $view->e($epss['status']) ?></h2></div>
        <div class="small"><?= $view->e($epss['result'] ?? '') ?></div>
        <?php if (!empty($epss['summary']['score_date'])): ?>
            <div class="small ts-subtle mt-1">Score date: <?= $view->e($epss['summary']['score_date']) ?> · <?= $view->e($epss['summary']['interpretation'] ?? '') ?></div>
        <?php endif; ?>
    </div>
<?php endif; ?>

<?php if ($nvd !== null): ?>
    <div class="ts-card">
        <div class="ts-card-header"><h2 class="ts-card-title">NIST NVD CVE API 2.0 Result — <?= $view->e($nvd['status']) ?></h2></div>
        <div class="small fw-semibold mb-2"><?= $view->e($nvd['result'] ?? '') ?></div>
        <?php if (!empty($nvd['summary']['description'])): ?>
            <p class="small ts-muted mb-2"><?= $view->e($nvd['summary']['description']) ?></p>
        <?php endif; ?>
        <?php if (!empty($nvd['summary']['cvss_metrics'])): ?>
            <div class="small mb-2"><strong>CVSS Vectors (original version preserved):</strong></div>
            <ul class="small ts-mono mb-2">
                <?php foreach ($nvd['summary']['cvss_metrics'] as $m): ?>
                    <li>v<?= $view->e($m['version'] ?? '?') ?> <?= $view->e($m['base_score'] ?? '?') ?> (<?= $view->e($m['base_severity'] ?? '') ?>) — <?= $view->e($m['vector_string'] ?? '') ?></li>
                <?php endforeach; ?>
            </ul>
        <?php endif; ?>
        <div class="small ts-subtle">This product uses data from the NVD API but is not endorsed or certified by the NVD.</div>
    </div>
<?php endif; ?>
