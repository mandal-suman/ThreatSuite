<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var list<array<string, mixed>> $watchlists */
/** @var list<array<string, mixed>> $allowlists */
/** @var string|null $success */
/** @var string|null $error */
?>
<?= $view->component('page_header', [
    'title' => 'IOC Watchlists & Expiring Allowlists',
    'subtitle' => 'Local tenant-scoped monitoring of new ThreatSuite sightings only. Does not perform continuous external lookups.',
]) ?>

<?php if (!empty($success)): ?><?= $view->component('alert_banner', ['type' => 'success', 'message' => $success]) ?><?php endif; ?>
<?php if (!empty($error)): ?><?= $view->component('alert_banner', ['type' => 'danger', 'message' => $error]) ?><?php endif; ?>

<div class="row g-4">
    <div class="col-lg-6">
        <div class="ts-card mb-3">
            <h2 class="ts-card-title mb-2">Watchlists</h2>
            <?php if ($auth->hasPermission('iocs.create')): ?>
                <form method="post" action="/iocs/watchlists" class="row g-2 mb-3">
                    <?= $view->csrfField() ?>
                    <div class="col-md-3"><select name="indicator_type" class="form-select form-select-sm"><option value="domain">Domain</option><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option><option value="url">URL</option><option value="sha256">SHA-256</option></select></div>
                    <div class="col-md-5"><input type="text" name="value" class="form-control form-control-sm ts-mono" placeholder="Indicator value" required></div>
                    <div class="col-md-4"><input type="date" name="expires_at" class="form-control form-control-sm" value="<?= gmdate('Y-m-d', time() + 30 * 86400) ?>" required></div>
                    <div class="col-md-8"><input type="text" name="label" class="form-control form-control-sm" placeholder="Watchlist label" required></div>
                    <div class="col-md-4"><button type="submit" class="btn btn-primary btn-sm w-100 justify-content-center">Add Watchlist</button></div>
                </form>
            <?php endif; ?>
            <?php if ($watchlists === []): ?>
                <p class="small ts-muted mb-0">No active watchlist items.</p>
            <?php else: ?>
                <div class="ts-table-wrap"><table class="ts-table"><thead><tr><th>Indicator</th><th>Label</th><th>Matches</th><th>Expires</th></tr></thead><tbody>
                    <?php foreach ($watchlists as $w): ?>
                        <tr><td class="ts-mono small"><?= $view->e($w['normalized_value']) ?></td><td class="small"><?= $view->e($w['label']) ?></td><td class="ts-num small"><?= (int) $w['match_count'] ?></td><td class="ts-mono small ts-subtle"><?= $view->e(substr((string) $w['expires_at'], 0, 10)) ?></td></tr>
                    <?php endforeach; ?>
                </tbody></table></div>
            <?php endif; ?>
        </div>
    </div>
    <div class="col-lg-6">
        <div class="ts-card mb-3">
            <h2 class="ts-card-title mb-2">Expiring Allowlists</h2>
            <?php if ($auth->hasPermission('iocs.update')): ?>
                <form method="post" action="/iocs/allowlists" class="row g-2 mb-3">
                    <?= $view->csrfField() ?>
                    <div class="col-md-3"><select name="indicator_type" class="form-select form-select-sm"><option value="domain">Domain</option><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option><option value="url">URL</option><option value="sha256">SHA-256</option></select></div>
                    <div class="col-md-5"><input type="text" name="value" class="form-control form-control-sm ts-mono" placeholder="Indicator value" required></div>
                    <div class="col-md-4"><input type="date" name="expires_at" class="form-control form-control-sm" value="<?= gmdate('Y-m-d', time() + 90 * 86400) ?>" required></div>
                    <div class="col-md-8"><input type="text" name="reason" class="form-control form-control-sm" placeholder="Reason for temporary allowlist" required minlength="5"></div>
                    <div class="col-md-4"><button type="submit" class="btn btn-secondary btn-sm w-100 justify-content-center">Add Allowlist</button></div>
                </form>
            <?php endif; ?>
            <?php if ($allowlists === []): ?>
                <p class="small ts-muted mb-0">No active allowlist entries.</p>
            <?php else: ?>
                <div class="ts-table-wrap"><table class="ts-table"><thead><tr><th>Indicator</th><th>Reason</th><th>Expires</th></tr></thead><tbody>
                    <?php foreach ($allowlists as $a): ?>
                        <tr><td class="ts-mono small"><?= $view->e($a['normalized_value']) ?></td><td class="small"><?= $view->e($a['reason']) ?></td><td class="ts-mono small ts-subtle"><?= $view->e(substr((string) $a['expires_at'], 0, 10)) ?></td></tr>
                    <?php endforeach; ?>
                </tbody></table></div>
            <?php endif; ?>
        </div>
    </div>
</div>
