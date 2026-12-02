<?php
/** @var \ThreatSuite\Core\View $view */
/** @var list<array<string, mixed>> $analysts */
/** @var array<string, string> $errors */
/** @var array<string, mixed> $old */
/** @var string|null $error */
?>
<?= $view->component('page_header', [
    'title' => 'Create Investigation Case',
    'subtitle' => 'Open a new tenant-scoped case container to track evidence, notes, and findings.',
]) ?>

<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<form method="post" action="/cases" class="ts-card ts-max-w-form" data-ts-submit-lock="1">
    <?= $view->csrfField() ?>
    <div class="row g-3">
        <div class="col-12">
            <label for="caseTitle" class="form-label">Case Title <span class="ts-subtle">(Required)</span></label>
            <input type="text" id="caseTitle" name="title" class="form-control" required maxlength="200" value="<?= $view->e($old['title'] ?? '') ?>" placeholder="Suspected credential phishing campaign targeting finance">
        </div>
        <div class="col-12">
            <label for="caseSummary" class="form-label">Initial Investigation Summary <span class="ts-subtle">(Required)</span></label>
            <textarea id="caseSummary" name="summary" rows="4" class="form-control" required placeholder="Describe initial scope, reporting source, and evidence expected..."><?= $view->e($old['summary'] ?? '') ?></textarea>
        </div>
        <div class="col-md-4">
            <label for="caseSeverity" class="form-label">Initial Severity <span class="ts-subtle">(Required)</span></label>
            <select id="caseSeverity" name="severity" class="form-select">
                <?php foreach (['informational', 'low', 'medium', 'high', 'critical'] as $sv): ?>
                    <option value="<?= $sv ?>" <?= (($old['severity'] ?? 'medium') === $sv) ? 'selected' : '' ?>><?= ucfirst($sv) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-4">
            <label for="caseCategory" class="form-label">Category</label>
            <select id="caseCategory" name="category" class="form-select">
                <?php foreach (['general', 'phishing', 'auth_abuse', 'suspicious_url', 'dns_infra', 'ioc_triage'] as $cat): ?>
                    <option value="<?= $cat ?>" <?= (($old['category'] ?? 'general') === $cat) ? 'selected' : '' ?>><?= ucwords(str_replace('_', ' ', $cat)) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-4">
            <label for="caseAccessPolicy" class="form-label">Access Policy</label>
            <select id="caseAccessPolicy" name="access_policy" class="form-select">
                <option value="organization" <?= (($old['access_policy'] ?? 'organization') === 'organization') ? 'selected' : '' ?>>Organization-wide</option>
                <option value="restricted" <?= (($old['access_policy'] ?? '') === 'restricted') ? 'selected' : '' ?>>Restricted to case members</option>
            </select>
        </div>
        <div class="col-md-6">
            <label for="caseLead" class="form-label">Lead Analyst</label>
            <select id="caseLead" name="lead_analyst_id" class="form-select">
                <?php foreach ($analysts as $an): ?>
                    <option value="<?= (int) $an['id'] ?>"><?= $view->e($an['full_name']) ?> (<?= $view->e($an['email']) ?>)</option>
                <?php endforeach; ?>
            </select>
        </div>
    </div>

    <div class="d-flex gap-2 mt-4">
        <button type="submit" class="btn btn-primary">Create Case</button>
        <a href="/cases" class="btn btn-secondary">Cancel</a>
    </div>
</form>
