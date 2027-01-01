<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var array<string, mixed> $ioc */
/** @var list<array<string, mixed>> $sightings */
/** @var list<array<string, mixed>> $enrichments */
/** @var list<array<string, mixed>> $matchingProviders */
/** @var string|null $success */
/** @var string|null $error */

$tags = json_decode((string) ($ioc['tags_json'] ?? '[]'), true) ?: [];
?>
<?= $view->component('page_header', [
    'title' => (string) $ioc['normalized_value'],
    'subtitle' => strtoupper((string) $ioc['indicator_type']) . ' · Source: ' . $ioc['source_provider'] . ' · First seen: ' . $view->formatTime((string) $ioc['first_seen_at'], $auth->organizationTimezone),
]) ?>

<?php if (!empty($success)): ?>
    <?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?>
<?php endif; ?>
<?php if (!empty($error)): ?>
    <?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?>
<?php endif; ?>

<div class="row g-4">
    <div class="col-lg-5">
        <div class="ts-card mb-4">
            <div class="ts-card-header">
                <h2 class="ts-card-title">Indicator Provenance</h2>
                <?= $view->component('badge', ['type' => 'severity', 'value' => $ioc['threat_level'] === 'info' ? 'informational' : (string) $ioc['threat_level']]) ?>
            </div>
            <dl class="row g-2 small mb-0">
                <dt class="col-4 ts-subtle">Normalized</dt>
                <dd class="col-8 ts-mono mb-1"><?= $view->e($ioc['normalized_value']) ?></dd>
                <dt class="col-4 ts-subtle">Original</dt>
                <dd class="col-8 ts-mono mb-1"><?= $view->e($ioc['original_value']) ?></dd>
                <dt class="col-4 ts-subtle">TLP</dt>
                <dd class="col-8 ts-mono mb-1"><?= $view->e($ioc['tlp']) ?></dd>
                <dt class="col-4 ts-subtle">Confidence</dt>
                <dd class="col-8 ts-num mb-1"><?= (int) $ioc['confidence'] ?>%</dd>
                <dt class="col-4 ts-subtle">Disposition</dt>
                <dd class="col-8 mb-1"><?= $view->e(ucwords(str_replace('_', ' ', (string) $ioc['disposition']))) ?></dd>
                <dt class="col-4 ts-subtle">Ingestion</dt>
                <dd class="col-8 mb-1"><?= $view->e($ioc['ingestion_method']) ?> (<?= $view->e($ioc['source_provider']) ?>)</dd>
                <dt class="col-4 ts-subtle">Tags</dt>
                <dd class="col-8 mb-0"><?= $tags !== [] ? $view->e(implode(', ', $tags)) : '—' ?></dd>
            </dl>
        </div>

        <?php if ($auth->hasPermission('iocs.update')): ?>
            <div class="ts-card">
                <div class="ts-card-header"><h2 class="ts-card-title">Analyst Assessment &amp; Disposition</h2></div>
                <form method="post" action="/iocs/<?= $view->e($ioc['ioc_uid']) ?>/assess" data-ts-submit-lock="1">
                    <?= $view->csrfField() ?>
                    <div class="row g-2 mb-2">
                        <div class="col-md-6">
                            <label class="form-label">Threat Level</label>
                            <select name="threat_level" class="form-select form-select-sm">
                                <?php foreach (['info', 'low', 'medium', 'high', 'critical'] as $lv): ?>
                                    <option value="<?= $lv ?>" <?= $ioc['threat_level'] === $lv ? 'selected' : '' ?>><?= ucfirst($lv) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="col-md-6">
                            <label class="form-label">Confidence (0–100)</label>
                            <input type="number" name="confidence" class="form-control form-control-sm" min="0" max="100" value="<?= (int) $ioc['confidence'] ?>">
                        </div>
                        <div class="col-md-6">
                            <label class="form-label">TLP Marking</label>
                            <select name="tlp" class="form-select form-select-sm">
                                <?php foreach (['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'] as $tlp): ?>
                                    <option value="<?= $tlp ?>" <?= $ioc['tlp'] === $tlp ? 'selected' : '' ?>><?= $tlp ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="col-md-6">
                            <label class="form-label">Disposition</label>
                            <select name="disposition" class="form-select form-select-sm">
                                <?php foreach (['active', 'false_positive', 'allowlisted', 'expired', 'revoked'] as $dp): ?>
                                    <option value="<?= $dp ?>" <?= $ioc['disposition'] === $dp ? 'selected' : '' ?>><?= ucwords(str_replace('_', ' ', $dp)) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                    </div>
                    <div class="mb-2">
                        <label class="form-label">Disposition / Override Rationale</label>
                        <input type="text" name="disposition_reason" class="form-control form-control-sm" value="<?= $view->e($ioc['disposition_reason'] ?? '') ?>" placeholder="Reason for severity/disposition change">
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Analyst Notes</label>
                        <textarea name="analyst_notes" rows="3" class="form-control form-control-sm"><?= $view->e($ioc['analyst_notes'] ?? '') ?></textarea>
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Save Assessment</button>
                </form>
            </div>
        <?php endif; ?>
    </div>

    <div class="col-lg-7">
        <div class="ts-card">
            <div class="ts-card-header"><h2 class="ts-card-title">Sightings &amp; Evidence Provenance (<?= count($sightings) ?>)</h2></div>
            <?php if ($sightings === []): ?>
                <p class="ts-muted small mb-0">No artifact or case sightings linked yet.</p>
            <?php else: ?>
                <div class="ts-table-wrap">
                    <table class="ts-table">
                        <thead><tr><th>Case</th><th>Artifact</th><th>Module</th><th>Field Context</th><th>Observed</th></tr></thead>
                        <tbody>
                        <?php foreach ($sightings as $s): ?>
                            <tr>
                                <td>
                                    <?php if (!empty($s['case_key'])): ?>
                                        <a href="/cases/<?= (int) $s['case_id'] ?>" class="ts-mono small text-decoration-none"><?= $view->e($s['case_key']) ?></a>
                                    <?php else: ?>
                                        —
                                    <?php endif; ?>
                                </td>
                                <td class="small">
                                    <?php if (!empty($s['artifact_uid'])): ?>
                                        <a href="/evidence/<?= $view->e($s['artifact_uid']) ?>" class="text-decoration-none"><?= $view->e($s['original_filename']) ?></a>
                                    <?php else: ?>
                                        Manual entry
                                    <?php endif; ?>
                                </td>
                                <td class="small"><?= $view->e($s['source_module']) ?></td>
                                <td class="small ts-muted"><?= $view->e($s['field_context']) ?><?= $s['line_reference'] ? ' (L' . (int) $s['line_reference'] . ')' : '' ?></td>
                                <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime((string) $s['observed_at'], $auth->organizationTimezone)) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>

        <div class="ts-card mt-4">
            <div class="ts-card-header">
                <h2 class="ts-card-title">External Provider Enrichment (Optional)</h2>
            </div>
            <p class="ts-subtle small mb-3">Provider responses are preserved separately as supporting intelligence and never automatically overwrite your analyst disposition or severity.</p>

            <?php if (in_array((string) $ioc['indicator_type'], ['ipv4', 'ipv6'], true) && empty($hasApprovedIpReputation)): ?>
                <div class="alert alert-warning small py-2 mb-3" role="status">
                    No approved external IP reputation source is configured. IPinfo Lite provides country/ASN context only — not an abuse verdict.
                </div>
            <?php endif; ?>

            <?php if ($auth->hasPermission('enrichment.run') && $matchingProviders !== []): ?>
                <form method="post" action="/enrichment/lookup" class="p-3 rounded border mb-3" data-ts-submit-lock="1">
                    <?= $view->csrfField() ?>
                    <input type="hidden" name="indicator_type" value="<?= $view->e($ioc['indicator_type']) ?>">
                    <input type="hidden" name="indicator_value" value="<?= $view->e($ioc['normalized_value']) ?>">
                    <input type="hidden" name="redirect_to" value="/iocs/<?= $view->e($ioc['ioc_uid']) ?>">
                    <div class="row g-2 align-items-end mb-2">
                        <div class="col-md-6">
                            <label class="form-label">Enabled Provider</label>
                            <select name="provider_key" class="form-select form-select-sm" required>
                                <?php foreach ($matchingProviders as $mp): ?>
                                    <option value="<?= $view->e($mp['provider_key']) ?>"><?= $view->e($mp['display_name']) ?> (<?= $view->e($mp['visibility_default']) ?>)</option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="col-md-6">
                            <button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Run External Lookup</button>
                        </div>
                    </div>
                    <div class="form-check">
                        <input class="form-check-input" type="checkbox" name="confirm_external" value="1" id="confirmIocExternal" required>
                        <label class="form-check-label small ts-muted" for="confirmIocExternal">
                            I confirm sending <code class="ts-mono"><?= $view->e($ioc['normalized_value']) ?></code> externally according to organization data-sharing policy.
                        </label>
                    </div>
                </form>
            <?php elseif ($auth->hasPermission('enrichment.run')): ?>
                <div class="small ts-muted mb-3">No external provider is currently enabled for <?= $view->e(strtoupper((string) $ioc['indicator_type'])) ?> indicators. Administrators can configure providers under <a href="/admin/providers">External Providers</a>.</div>
            <?php endif; ?>

            <?php if ($enrichments !== []): ?>
                <div class="ts-table-wrap">
                    <table class="ts-table">
                        <thead><tr><th>Provider</th><th>Status</th><th>Provider Output</th><th>Fetched (UTC)</th></tr></thead>
                        <tbody>
                        <?php foreach ($enrichments as $en): ?>
                            <tr>
                                <td class="ts-mono small">
                                    <?= $view->e($en['provider_key']) ?>
                                    <?php if (!empty($en['is_historical'])): ?>
                                        <span class="ts-pill ts-status-closed ms-1">Historical — retired</span>
                                    <?php endif; ?>
                                </td>
                                <td><?= $view->component('badge', ['type' => 'result', 'value' => in_array($en['status'], ['no_match', 'not_found'], true) ? 'partial' : (in_array($en['status'], ['success', 'match'], true) ? 'success' : 'failure')]) ?></td>
                                <td class="small">
                                    <?= $view->e($en['provider_result'] ?? ($en['error_message'] ?? $en['status'])) ?>
                                    <?php if (!empty($en['attribution_text'])): ?>
                                        <div class="ts-subtle ts-fs-xs"><?= $view->e($en['attribution_text']) ?></div>
                                    <?php endif; ?>
                                </td>
                                <td class="ts-num small ts-subtle"><?= $view->e($view->formatTime($en['fetched_at'], $auth->organizationTimezone)) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>
