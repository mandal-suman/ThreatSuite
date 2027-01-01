<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, mixed> $currentCase */
/** @var string $activeTab */
/** @var list<array<string, mixed>> $artifacts */
/** @var list<array<string, mixed>> $caseIocs */
/** @var list<array<string, mixed>> $caseCorrelations */
/** @var list<array<string, mixed>> $caseReports */
/** @var list<array<string, mixed>> $notes */
/** @var list<array<string, mixed>> $events */
/** @var list<array<string, mixed>> $members */
/** @var list<array<string, mixed>> $analysts */
/** @var string|null $success */
/** @var string|null $error */

$caseId = (int) $currentCase['id'];
$manifestBtn = $auth->hasPermission('artifacts.view')
    ? '<a href="/cases/' . $caseId . '/evidence/manifest" class="btn btn-secondary btn-sm"><i data-lucide="download" width="16" height="16" aria-hidden="true"></i><span>Export Manifest</span></a>'
    : '';
?>
<?= $view->component('page_header', [
    'title' => $currentCase['case_key'] . ' — ' . $currentCase['title'],
    'subtitle' => 'Lead: ' . ($currentCase['lead_analyst_name'] ?? 'Unassigned') . ' · Access: ' . ucfirst((string) $currentCase['access_policy']) . ' · Created ' . $view->formatTime((string) $currentCase['created_at'], $auth->organizationTimezone),
    'actionsHtml' => $manifestBtn,
]) ?>

<div class="d-flex flex-wrap gap-2 mb-3 align-items-center">
    <?= $view->component('badge', ['type' => 'severity', 'value' => (string) $currentCase['severity']]) ?>
    <?= $view->component('badge', ['type' => 'status', 'value' => (string) $currentCase['status']]) ?>
    <span class="ts-pill ts-status-pending"><?= $view->e(ucwords(str_replace('_', ' ', (string) $currentCase['category']))) ?></span>
</div>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<ul class="nav nav-tabs mb-4" role="tablist">
    <?php foreach ([
        'overview' => 'Overview',
        'evidence' => 'Evidence (' . count($artifacts) . ')',
        'findings' => 'Findings (' . count($caseFindings ?? []) . ')',
        'iocs' => 'IOCs (' . count($caseIocs) . ')',
        'correlations' => 'Correlations (' . count($caseCorrelations) . ')',
        'relationships' => 'Relationships (' . count($caseRelations ?? []) . ')',
        'tasks' => 'Tasks (' . count($caseTasks ?? []) . ')',
        'links' => 'Linked Cases (' . count($linkedCases ?? []) . ')',
        'reports' => 'Reports (' . count($caseReports) . ')',
        'notes' => 'Notes (' . count($notes) . ')',
        'timeline' => 'Timeline',
        'access' => 'Access',
    ] as $tabKey => $tabLabel): ?>
        <li class="nav-item">
            <a class="nav-link <?= $activeTab === $tabKey ? 'active' : '' ?>" href="/cases/<?= $caseId ?>?tab=<?= $tabKey ?>"><?= $view->e($tabLabel) ?></a>
        </li>
    <?php endforeach; ?>
</ul>

<?php if ($activeTab === 'overview'): ?>
    <div class="row g-4">
        <div class="col-lg-8">
            <div class="ts-card mb-4">
                <div class="ts-card-header"><h2 class="ts-card-title">Investigation Summary</h2></div>
                <p class="mb-0 ts-pre-wrap"><?= $view->e($currentCase['summary']) ?></p>
                <?php if ($currentCase['status'] === 'closed' && !empty($currentCase['closure_summary'])): ?>
                    <hr class="my-3">
                    <div class="small fw-semibold mb-1">
                        Closure Summary
                        <?php if (!empty($currentCase['closure_code']) && isset($closureCodes[$currentCase['closure_code']])): ?>
                            <span class="ts-pill ts-status-closed ms-1"><?= $view->e($closureCodes[$currentCase['closure_code']]) ?></span>
                        <?php endif; ?>
                        (<?= $view->e($currentCase['closer_name'] ?? 'Unknown') ?> · <?= $view->e($view->formatTime((string) $currentCase['closed_at'], $auth->organizationTimezone)) ?>)
                    </div>
                    <p class="mb-0 small ts-muted ts-pre-wrap"><?= $view->e($currentCase['closure_summary']) ?></p>
                <?php endif; ?>
            </div>
        </div>

        <div class="col-lg-4">
            <?php if ($auth->hasAnyPermission('cases.update', 'cases.close', 'cases.reopen')): ?>
                <div class="ts-card mb-3">
                    <div class="ts-card-header"><h2 class="ts-card-title">Lifecycle &amp; Status</h2></div>
                    <form method="post" action="/cases/<?= $caseId ?>/status" data-ts-submit-lock="1">
                        <?= $view->csrfField() ?>
                        <div class="mb-2">
                            <label for="statusSelect" class="form-label">Case Status</label>
                            <select id="statusSelect" name="status" class="form-select form-select-sm">
                                <?php foreach (['open', 'investigating', 'pending', 'closed'] as $st): ?>
                                    <option value="<?= $st ?>" <?= ($currentCase['status'] === $st) ? 'selected' : '' ?>><?= ucfirst($st) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="mb-2">
                            <label for="closureCode" class="form-label">Closure Outcome Code</label>
                            <select id="closureCode" name="closure_code" class="form-select form-select-sm">
                                <option value="">— Select outcome (optional) —</option>
                                <?php foreach (($closureCodes ?? []) as $ccKey => $ccLabel): ?>
                                    <option value="<?= $view->e($ccKey) ?>" <?= (($currentCase['closure_code'] ?? '') === $ccKey) ? 'selected' : '' ?>><?= $view->e($ccLabel) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="mb-3">
                            <label for="closureSummary" class="form-label">Closure Summary <span class="ts-subtle">(Required when closing)</span></label>
                            <textarea id="closureSummary" name="closure_summary" rows="2" class="form-control form-control-sm" placeholder="Outcome and findings summary..."><?= $view->e($currentCase['closure_summary'] ?? '') ?></textarea>
                        </div>
                        <?php if (!empty($incompleteHighTasks)): ?>
                            <div class="alert alert-warning py-1 px-2 small mb-2">
                                <?= (int) $incompleteHighTasks ?> high/critical task(s) remain incomplete.
                            </div>
                        <?php endif; ?>
                        <button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Update Status</button>
                    </form>
                </div>
            <?php endif; ?>

            <?php if ($auth->hasPermission('cases.update')): ?>
                <div class="ts-card">
                    <div class="ts-card-header"><h2 class="ts-card-title">Severity Assessment</h2></div>
                    <form method="post" action="/cases/<?= $caseId ?>/severity" data-ts-submit-lock="1">
                        <?= $view->csrfField() ?>
                        <div class="mb-2">
                            <label for="severitySelect" class="form-label">Severity</label>
                            <select id="severitySelect" name="severity" class="form-select form-select-sm">
                                <?php foreach (['informational', 'low', 'medium', 'high', 'critical'] as $sv): ?>
                                    <option value="<?= $sv ?>" <?= ($currentCase['severity'] === $sv) ? 'selected' : '' ?>><?= ucfirst($sv) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="mb-3">
                            <label for="severityRationale" class="form-label">Rationale</label>
                            <input type="text" id="severityRationale" name="rationale" class="form-control form-control-sm" placeholder="Reason for severity change">
                        </div>
                        <button type="submit" class="btn btn-secondary btn-sm w-100 justify-content-center">Update Severity</button>
                    </form>
                </div>
            <?php endif; ?>
        </div>
    </div>

<?php elseif ($activeTab === 'evidence'): ?>
    <?php if ($auth->hasPermission('artifacts.upload')): ?>
        <form method="post" action="/cases/<?= $caseId ?>/evidence" enctype="multipart/form-data" class="ts-card mb-4" data-ts-submit-lock="1" data-loading-label="Quarantining...">
            <?= $view->csrfField() ?>
            <div class="row g-3 align-items-end">
                <div class="col-md-8">
                    <label for="evidenceFile" class="form-label">Quarantine New Evidence Artifact <span class="ts-subtle">(Allowed: .eml, .log, .txt, .csv, .json)</span></label>
                    <input type="file" id="evidenceFile" name="artifact" class="form-control form-control-sm" required>
                </div>
                <div class="col-md-4">
                    <button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">
                        <i data-lucide="upload" width="16" height="16" aria-hidden="true"></i>
                        <span>Upload &amp; Quarantine</span>
                    </button>
                </div>
            </div>
        </form>
    <?php endif; ?>

    <?php if ($artifacts === []): ?>
        <?= $view->component('empty_state', [
            'title' => 'No quarantined evidence artifacts yet',
            'message' => 'Uploaded .eml, log, CSV, or JSON files are quarantined outside the web root with SHA-256 verification.',
            'icon' => 'lock',
        ]) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead>
                    <tr>
                        <th>Original Filename</th>
                        <th>Type</th>
                        <th class="text-end">Size</th>
                        <th>SHA-256</th>
                        <th>Integrity</th>
                        <th>Ingested</th>
                        <th class="text-end">Actions</th>
                    </tr>
                </thead>
                <tbody>
                <?php foreach ($artifacts as $a): ?>
                    <tr>
                        <td>
                            <a href="/evidence/<?= $view->e($a['artifact_uid']) ?>" class="fw-semibold text-decoration-none"><?= $view->e($a['original_filename']) ?></a>
                            <?php if ((int) $a['is_duplicate_content'] === 1): ?>
                                <span class="ts-pill ts-status-pending ms-1">Duplicate SHA-256</span>
                            <?php endif; ?>
                            <?php if ((int) $a['legal_hold'] === 1): ?>
                                <span class="ts-pill ts-sev-medium ms-1">Legal Hold</span>
                            <?php endif; ?>
                        </td>
                        <td class="small ts-muted"><?= $view->e($a['artifact_type']) ?></td>
                        <td class="text-end ts-num small"><?= $view->e($view->formatBytes((int) $a['file_size'])) ?></td>
                        <td class="ts-mono small" title="<?= $view->e($a['sha256_hash']) ?>"><?= $view->e(substr((string) $a['sha256_hash'], 0, 16)) ?>…</td>
                        <td><?= $view->component('badge', ['type' => 'integrity', 'value' => (string) $a['integrity_status']]) ?></td>
                        <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $a['ingested_at'], $auth->organizationTimezone)) ?></td>
                        <td class="text-end">
                            <a href="/evidence/<?= $view->e($a['artifact_uid']) ?>" class="btn btn-secondary btn-sm">Inspect</a>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>

<?php elseif ($activeTab === 'findings'): ?>
    <div class="d-flex justify-content-between align-items-center mb-3">
        <div class="small ts-muted">Unified provenance-backed findings linked to this case.</div>
        <a href="/findings?case_id=<?= $caseId ?>" class="btn btn-secondary btn-sm">Open in Findings Workbench</a>
    </div>
    <?php if (empty($caseFindings)): ?>
        <?= $view->component('empty_state', ['title' => 'No unified findings recorded for this case yet', 'message' => 'Run workbench analyses to emit structured findings with provenance and separate confidence.', 'icon' => 'shield-alert']) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead><tr><th>Finding</th><th>Module / Kind</th><th>Severity</th><th>Confidence</th><th>Disposition</th></tr></thead>
                <tbody>
                <?php foreach ($caseFindings as $cf): ?>
                    <tr>
                        <td><a href="/findings/<?= $view->e($cf['finding_uid']) ?>" class="fw-semibold text-decoration-none"><?= $view->e($cf['title']) ?></a><div class="small ts-subtle ts-mono"><?= $view->e($cf['finding_type']) ?></div></td>
                        <td class="small"><?= $view->e($cf['source_module']) ?> · <?= $view->e($cf['source_kind']) ?></td>
                        <td><?= $view->component('badge', ['type' => 'severity', 'value' => (string) $cf['severity']]) ?></td>
                        <td class="ts-num small"><?= $cf['confidence'] !== null ? ((int) $cf['confidence'] . '%') : '—' ?></td>
                        <td class="small"><?= $view->e(ucwords(str_replace('_', ' ', (string) $cf['current_disposition']))) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>

<?php elseif ($activeTab === 'relationships'): ?>
    <div class="d-flex justify-content-between align-items-center mb-3">
        <div class="small ts-muted">Evidence-backed relationships for this case. Shared indicators do not prove common attribution.</div>
        <a href="/relationships?case_id=<?= $caseId ?>" class="btn btn-secondary btn-sm">Open Relationship Explorer</a>
    </div>
    <?php if (empty($caseRelations)): ?>
        <?= $view->component('empty_state', ['title' => 'No relationships recorded for this case yet', 'message' => 'Edges appear as artifacts, IOCs, findings, and enrichments link entities together.', 'icon' => 'network']) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead><tr><th>Source</th><th>Relation</th><th>Target</th><th>Origin</th><th>Explanation</th></tr></thead>
                <tbody>
                <?php foreach ($caseRelations as $rel): ?>
                    <tr>
                        <td class="small ts-mono"><?= $view->e($rel['source_type']) ?>:<?= $view->e($rel['source_id']) ?></td>
                        <td><span class="ts-pill ts-status-investigating"><?= $view->e($rel['relationship_type']) ?></span></td>
                        <td class="small ts-mono"><?= $view->e($rel['target_type']) ?>:<?= $view->e($rel['target_id']) ?></td>
                        <td class="small"><?= $view->e($rel['origin_module']) ?></td>
                        <td class="small ts-muted"><?= $view->e($rel['explanation']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>

<?php elseif ($activeTab === 'tasks'): ?>
    <?php if ($auth->hasPermission('cases.update')): ?>
        <div class="row g-3 mb-4">
            <div class="col-lg-8">
                <form method="post" action="/cases/<?= $caseId ?>/tasks" class="ts-card h-100" data-ts-submit-lock="1">
                    <?= $view->csrfField() ?>
                    <div class="ts-card-header"><h2 class="ts-card-title">Add Investigation Task</h2></div>
                    <div class="row g-2 align-items-end">
                        <div class="col-md-5"><label class="form-label">Title</label><input type="text" name="title" class="form-control form-control-sm" required minlength="3" maxlength="200"></div>
                        <div class="col-md-3"><label class="form-label">Category</label><input type="text" name="task_category" class="form-control form-control-sm" value="investigation"></div>
                        <div class="col-md-2"><label class="form-label">Priority</label><select name="priority" class="form-select form-select-sm"><option value="low">Low</option><option value="medium" selected>Medium</option><option value="high">High</option><option value="critical">Critical</option></select></div>
                        <div class="col-md-2"><button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Add Task</button></div>
                        <div class="col-md-6"><label class="form-label">Instructions (Optional)</label><input type="text" name="instructions" class="form-control form-control-sm" maxlength="1000"></div>
                        <div class="col-md-3"><label class="form-label">Assignee</label><select name="assignee_user_id" class="form-select form-select-sm"><option value="">Unassigned</option><?php foreach ($analysts as $an): ?><option value="<?= (int) $an['id'] ?>"><?= $view->e($an['full_name']) ?></option><?php endforeach; ?></select></div>
                        <div class="col-md-3"><label class="form-label">Due (UTC)</label><input type="date" name="due_at" class="form-control form-control-sm"></div>
                    </div>
                </form>
            </div>
            <div class="col-lg-4">
                <form method="post" action="/cases/<?= $caseId ?>/tasks/template" class="ts-card h-100" data-ts-submit-lock="1">
                    <?= $view->csrfField() ?>
                    <div class="ts-card-header"><h2 class="ts-card-title">Apply Checklist Template</h2></div>
                    <select name="template_key" class="form-select form-select-sm mb-2">
                        <?php foreach (($taskTemplates ?? []) as $tpl): ?>
                            <option value="<?= $view->e($tpl) ?>"><?= $view->e(ucwords(str_replace('_', ' ', $tpl))) ?></option>
                        <?php endforeach; ?>
                    </select>
                    <button type="submit" class="btn btn-secondary btn-sm w-100 justify-content-center">Add Template Tasks</button>
                    <div class="small ts-subtle mt-2">Templates guide triage steps; they do not assert a step succeeded.</div>
                </form>
            </div>
        </div>
    <?php endif; ?>
    <?php if (empty($caseTasks)): ?>
        <?= $view->component('empty_state', ['title' => 'No tasks yet', 'message' => 'Add a custom task or apply a guided investigation checklist template.', 'icon' => 'check-square']) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead><tr><th>Task</th><th>Priority</th><th>Assignee</th><th>Status</th><th class="text-end">Update</th></tr></thead>
                <tbody>
                <?php foreach ($caseTasks as $t): ?>
                    <tr>
                        <td>
                            <div class="fw-semibold small"><?= $view->e($t['title']) ?></div>
                            <?php if (!empty($t['instructions'])): ?><div class="small ts-subtle"><?= $view->e($t['instructions']) ?></div><?php endif; ?>
                        </td>
                        <td><?= $view->component('badge', ['type' => 'severity', 'value' => (string) $t['priority']]) ?></td>
                        <td class="small"><?= $view->e($t['assignee_name'] ?? 'Unassigned') ?></td>
                        <td><span class="ts-pill ts-status-open"><?= $view->e(ucwords(str_replace('_', ' ', (string) $t['status']))) ?></span></td>
                        <td class="text-end">
                            <?php if ($auth->hasPermission('cases.update')): ?>
                                <form method="post" action="/cases/<?= $caseId ?>/tasks/<?= $view->e($t['task_uid']) ?>/status" class="d-inline-flex gap-1">
                                    <?= $view->csrfField() ?>
                                    <select name="status" class="form-select form-select-sm ts-select-auto" aria-label="Task status">
                                        <?php foreach (['todo', 'in_progress', 'blocked', 'completed', 'cancelled'] as $ts): ?>
                                            <option value="<?= $ts ?>" <?= ($t['status'] === $ts) ? 'selected' : '' ?>><?= ucwords(str_replace('_', ' ', $ts)) ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                    <button type="submit" class="btn btn-secondary btn-sm">Save</button>
                                </form>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>

<?php elseif ($activeTab === 'links'): ?>
    <?php if ($auth->hasPermission('cases.update')): ?>
        <form method="post" action="/cases/<?= $caseId ?>/links" class="ts-card mb-4" data-ts-submit-lock="1">
            <?= $view->csrfField() ?>
            <div class="ts-card-header"><h2 class="ts-card-title">Link Related Case</h2></div>
            <div class="row g-2 align-items-end">
                <div class="col-md-4">
                    <label class="form-label">Target Case</label>
                    <select name="target_case_id" class="form-select form-select-sm" required>
                        <?php foreach (($orgCases ?? []) as $oc): if ((int) $oc['id'] === $caseId) continue; ?>
                            <option value="<?= (int) $oc['id'] ?>"><?= $view->e($oc['case_key']) ?> — <?= $view->e($oc['title']) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-3">
                    <label class="form-label">Relation Type</label>
                    <select name="relation_type" class="form-select form-select-sm">
                        <?php foreach (['same_ioc', 'same_sender_infra', 'same_artifact_hash', 'analyst_linked', 'possible_campaign'] as $rt): ?>
                            <option value="<?= $rt ?>"><?= ucwords(str_replace('_', ' ', $rt)) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-3">
                    <label class="form-label">Explanation</label>
                    <input type="text" name="explanation" class="form-control form-control-sm" required minlength="5" placeholder="Evidence basis for link">
                </div>
                <div class="col-md-2">
                    <div class="form-check mb-1"><input type="checkbox" class="form-check-input" name="analyst_confirmed" value="1" id="chkConfirmLink"><label class="form-check-label small" for="chkConfirmLink">Confirmed</label></div>
                    <button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Link Case</button>
                </div>
            </div>
        </form>
    <?php endif; ?>
    <?php if (empty($linkedCases)): ?>
        <?= $view->component('empty_state', ['title' => 'No linked cases', 'message' => 'Linking preserves separate evidence chains; cases are never merged automatically.', 'icon' => 'link-2']) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead><tr><th>Related Case</th><th>Relation</th><th>Explanation</th><th>Confirmed</th></tr></thead>
                <tbody>
                <?php foreach ($linkedCases as $lk): ?>
                    <tr>
                        <td><a href="/cases/<?= (int) ((int) $lk['source_case_id'] === $caseId ? $lk['target_case_id'] : $lk['source_case_id']) ?>" class="ts-mono fw-semibold"><?= $view->e($lk['related_case_key']) ?></a> <span class="small ts-muted"><?= $view->e($lk['related_case_title']) ?></span></td>
                        <td><span class="ts-pill ts-status-investigating"><?= $view->e($lk['relation_type']) ?></span></td>
                        <td class="small"><?= $view->e($lk['explanation']) ?></td>
                        <td class="small"><?= (int) $lk['analyst_confirmed'] === 1 ? 'Analyst confirmed' : 'Heuristic' ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>

<?php elseif ($activeTab === 'iocs'): ?>
    <div class="d-flex justify-content-between align-items-center mb-3">
        <div class="small ts-muted">Indicators observed or promoted from workbenches for this case.</div>
        <div class="d-flex gap-2">
            <a href="/envelopex?case_id=<?= $caseId ?>" class="btn btn-secondary btn-sm">EnvelopeX</a>
            <a href="/logsleuth?case_id=<?= $caseId ?>" class="btn btn-secondary btn-sm">LogSleuth</a>
            <a href="/urlscope?case_id=<?= $caseId ?>" class="btn btn-secondary btn-sm">URLScope</a>
            <a href="/dnsscope?case_id=<?= $caseId ?>" class="btn btn-secondary btn-sm">DNSScope</a>
        </div>
    </div>
    <?php if ($caseIocs === []): ?>
        <?= $view->component('empty_state', [
            'title' => 'No IOC sightings linked to this case yet',
            'message' => 'Run EnvelopeX or LogSleuth on case evidence and promote extracted indicators into IOCVault.',
            'icon' => 'database',
        ]) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead>
                    <tr><th>Indicator</th><th>Type</th><th>Threat</th><th>TLP</th><th>Source Module</th><th>Context</th></tr>
                </thead>
                <tbody>
                <?php foreach ($caseIocs as $ci): ?>
                    <tr>
                        <td><a href="/iocs/<?= $view->e($ci['ioc_uid']) ?>" class="ts-mono small text-decoration-none"><?= $view->e($ci['normalized_value']) ?></a></td>
                        <td class="ts-mono small"><?= $view->e($ci['indicator_type']) ?></td>
                        <td><?= $view->component('badge', ['type' => 'severity', 'value' => $ci['threat_level'] === 'info' ? 'informational' : (string) $ci['threat_level']]) ?></td>
                        <td class="ts-mono small"><?= $view->e($ci['tlp']) ?></td>
                        <td class="small"><?= $view->e($ci['source_module']) ?></td>
                        <td class="small ts-muted"><?= $view->e($ci['field_context']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>

<?php elseif ($activeTab === 'correlations'): ?>
    <?php if ($caseCorrelations === []): ?>
        <?= $view->component('empty_state', [
            'title' => 'No cross-module correlations for this case yet',
            'message' => 'Correlations appear automatically when indicators observed in EnvelopeX or LogSleuth match IOCVault or prior organization cases.',
            'icon' => 'git-merge',
        ]) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead>
                    <tr><th>Indicator</th><th>Match Source</th><th>Related Case / IOC</th><th>Context</th><th>Disposition</th></tr>
                </thead>
                <tbody>
                <?php foreach ($caseCorrelations as $co): ?>
                    <tr>
                        <td class="ts-mono small"><?= $view->e($co['normalized_value']) ?></td>
                        <td class="small"><?= $view->e(ucwords(str_replace('_', ' ', (string) $co['match_source']))) ?></td>
                        <td class="ts-mono small">
                            <?php if (!empty($co['related_case_key'])): ?>
                                <a href="/cases/<?= (int) $co['related_case_id'] ?>" class="text-decoration-none"><?= $view->e($co['related_case_key']) ?></a>
                            <?php elseif (!empty($co['ioc_uid'])): ?>
                                <a href="/iocs/<?= $view->e($co['ioc_uid']) ?>" class="text-decoration-none">IOCVault</a>
                            <?php else: ?>
                                —
                            <?php endif; ?>
                        </td>
                        <td class="small ts-muted"><?= $view->e($co['context_summary']) ?></td>
                        <td>
                            <form method="post" action="/correlations/<?= $view->e($co['correlation_uid']) ?>/disposition" class="d-inline-flex gap-1">
                                <?= $view->csrfField() ?>
                                <input type="hidden" name="redirect_to" value="/cases/<?= $caseId ?>?tab=correlations">
                                <select name="disposition" class="form-select form-select-sm ts-select-auto" aria-label="Correlation disposition">
                                    <?php foreach (['needs_review', 'relevant', 'expected_benign', 'false_positive'] as $disp): ?>
                                        <option value="<?= $disp ?>" <?= ($co['disposition'] === $disp) ? 'selected' : '' ?>><?= ucwords(str_replace('_', ' ', $disp)) ?></option>
                                    <?php endforeach; ?>
                                </select>
                                <button type="submit" class="btn btn-secondary btn-sm">Save</button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>

<?php elseif ($activeTab === 'reports'): ?>
    <div class="d-flex justify-content-between align-items-center mb-3">
        <div class="small ts-muted">Immutable versioned case report snapshots with provenance and SHA-256 verification.</div>
        <?php if ($auth->hasPermission('reports.generate')): ?>
            <a href="/reports?case_id=<?= $caseId ?>" class="btn btn-primary btn-sm">Generate Report Snapshot</a>
        <?php endif; ?>
    </div>
    <?php if ($caseReports === []): ?>
        <?= $view->component('empty_state', [
            'title' => 'No report snapshots generated for this case',
            'message' => 'Generate a versioned HTML/PDF snapshot when ready to preserve an immutable investigation record.',
            'icon' => 'file-text',
        ]) ?>
    <?php else: ?>
        <div class="ts-table-wrap">
            <table class="ts-table">
                <thead><tr><th>Version</th><th>Title</th><th>Generated By</th><th>Generated At</th><th class="text-end">Export</th></tr></thead>
                <tbody>
                <?php foreach ($caseReports as $rep): ?>
                    <tr>
                        <td class="ts-mono small">v<?= (int) $rep['version_number'] ?></td>
                        <td><a href="/reports/<?= $view->e($rep['report_uid']) ?>" class="text-decoration-none fw-semibold"><?= $view->e($rep['title']) ?></a></td>
                        <td class="small"><?= $view->e($rep['generated_by_name'] ?? 'System') ?></td>
                        <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $rep['generated_at'], $auth->organizationTimezone)) ?></td>
                        <td class="text-end">
                            <a href="/reports/<?= $view->e($rep['report_uid']) ?>/export?format=html" class="btn btn-secondary btn-sm">HTML</a>
                            <a href="/reports/<?= $view->e($rep['report_uid']) ?>/export?format=pdf" class="btn btn-secondary btn-sm">PDF</a>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>

<?php elseif ($activeTab === 'notes'): ?>
    <?php if ($auth->hasPermission('cases.update')): ?>
        <form method="post" action="/cases/<?= $caseId ?>/notes" class="ts-card mb-4" data-ts-submit-lock="1">
            <?= $view->csrfField() ?>
            <div class="mb-2">
                <label for="noteBody" class="form-label">Add Investigation Note <span class="ts-subtle">(Required)</span></label>
                <textarea id="noteBody" name="body" rows="3" class="form-control" required placeholder="Document analytical observations and supporting artifact references..."></textarea>
            </div>
            <div class="d-flex justify-content-between align-items-center">
                <select name="visibility" class="form-select form-select-sm ts-select-auto" aria-label="Note visibility">
                    <option value="internal">Internal analyst note</option>
                    <option value="report_visible">Report-visible note</option>
                </select>
                <button type="submit" class="btn btn-primary btn-sm">Add Note</button>
            </div>
        </form>
    <?php endif; ?>

    <?php if ($notes === []): ?>
        <p class="ts-muted small">No notes recorded on this case yet.</p>
    <?php else: ?>
        <div class="d-flex flex-column gap-3">
            <?php foreach ($notes as $n): ?>
                <div class="ts-card">
                    <div class="d-flex justify-content-between align-items-center mb-2 small">
                        <div>
                            <span class="fw-semibold"><?= $view->e($n['author_name']) ?></span>
                            <span class="ts-subtle ms-2"><?= $view->e($view->formatTime((string) $n['created_at'], $auth->organizationTimezone)) ?></span>
                        </div>
                        <span class="ts-pill ts-status-pending"><?= $view->e($n['visibility']) ?> · v<?= (int) $n['version'] ?></span>
                    </div>
                    <p class="mb-0 ts-pre-wrap"><?= $view->e($n['body']) ?></p>
                </div>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

<?php elseif ($activeTab === 'timeline'): ?>
    <div class="ts-card">
        <div class="ts-card-header"><h2 class="ts-card-title">Chronological Case Timeline</h2></div>
        <?php if ($events === []): ?>
            <p class="ts-muted small mb-0">No events recorded yet.</p>
        <?php else: ?>
            <div class="ts-table-wrap">
                <table class="ts-table">
                    <thead>
                        <tr>
                            <th>Time</th>
                            <th>Actor</th>
                            <th>Event</th>
                            <th>Summary</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php foreach ($events as $ev): ?>
                        <tr>
                            <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $ev['occurred_at'], $auth->organizationTimezone)) ?></td>
                            <td class="small"><?= $view->e($ev['actor_name'] ?? 'System') ?></td>
                            <td class="ts-mono small"><?= $view->e($ev['event_type']) ?></td>
                            <td class="small"><?= $view->e($ev['summary']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>

<?php elseif ($activeTab === 'access'): ?>
    <div class="row g-4">
        <div class="col-lg-6">
            <div class="ts-card">
                <div class="ts-card-header"><h2 class="ts-card-title">Assigned Case Members</h2></div>
                <div class="ts-table-wrap mb-3">
                    <table class="ts-table">
                        <thead>
                            <tr><th>User</th><th>Access Level</th><th>Added</th></tr>
                        </thead>
                        <tbody>
                        <?php foreach ($members as $m): ?>
                            <tr>
                                <td><?= $view->e($m['full_name']) ?> <div class="small ts-subtle"><?= $view->e($m['email']) ?></div></td>
                                <td><span class="ts-pill ts-status-open"><?= $view->e(ucfirst((string) $m['access_level'])) ?></span></td>
                                <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $m['added_at'], $auth->organizationTimezone)) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
        <div class="col-lg-6">
            <?php if ($auth->hasPermission('cases.assign')): ?>
                <div class="ts-card mb-3">
                    <div class="ts-card-header"><h2 class="ts-card-title">Reassign Lead Analyst</h2></div>
                    <form method="post" action="/cases/<?= $caseId ?>/assign" class="d-flex gap-2">
                        <?= $view->csrfField() ?>
                        <select name="lead_analyst_id" class="form-select form-select-sm" aria-label="Lead analyst">
                            <?php foreach ($analysts as $an): ?>
                                <option value="<?= (int) $an['id'] ?>" <?= ((int) ($currentCase['lead_analyst_id'] ?? 0) === (int) $an['id']) ? 'selected' : '' ?>>
                                    <?= $view->e($an['full_name']) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                        <button type="submit" class="btn btn-primary btn-sm">Assign</button>
                    </form>
                </div>
            <?php endif; ?>

            <?php if ($auth->hasPermission('cases.manage_access')): ?>
                <div class="ts-card">
                    <div class="ts-card-header"><h2 class="ts-card-title">Add Case Collaborator</h2></div>
                    <form method="post" action="/cases/<?= $caseId ?>/members" class="row g-2">
                        <?= $view->csrfField() ?>
                        <div class="col-md-7">
                            <select name="user_id" class="form-select form-select-sm" aria-label="Select user">
                                <?php foreach ($analysts as $an): ?>
                                    <option value="<?= (int) $an['id'] ?>"><?= $view->e($an['full_name']) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="col-md-3">
                            <select name="access_level" class="form-select form-select-sm" aria-label="Access level">
                                <option value="collaborator">Collaborator</option>
                                <option value="viewer">Viewer</option>
                            </select>
                        </div>
                        <div class="col-md-2">
                            <button type="submit" class="btn btn-secondary btn-sm w-100 justify-content-center">Add</button>
                        </div>
                    </form>
                </div>
            <?php endif; ?>
        </div>
    </div>
<?php endif; ?>
