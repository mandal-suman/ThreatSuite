<?php
/** @var \ThreatSuite\Core\View $view */
/** @var \ThreatSuite\Modules\Rbac\AuthContext $auth */
/** @var string $pageTitle */
/** @var string $currentPath */
/** @var list<array{label: string, url: string}> $breadcrumbs */
/** @var array{count: int, items: list<array<string, mixed>>}|null $navAlerts */
/** @var string $content */
$breadcrumbs = $breadcrumbs ?? [];
$currentPath = $currentPath ?? '/';
$navAlerts = $navAlerts ?? ['count' => 0, 'items' => []];
$isActive = static fn (string $prefix): string => ($currentPath === $prefix || ($prefix !== '/dashboard' && str_starts_with($currentPath, $prefix . '/'))) ? 'active' : '';
?>
<!DOCTYPE html>
<html lang="en" data-theme="dark" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= $view->e($pageTitle ?? 'ThreatSuite') ?> — ThreatSuite</title>
    <link rel="icon" type="image/png" href="/assets/images/ts-icon.png">
    <link rel="apple-touch-icon" href="/assets/images/ts-icon.png">
    <script src="/assets/js/theme-init.js"></script>
    <link rel="stylesheet" href="/assets/vendor/bootstrap/bootstrap.min.css">
    <link rel="stylesheet" href="/assets/css/tokens.css">
    <link rel="stylesheet" href="/assets/css/themes.css">
    <link rel="stylesheet" href="/assets/css/typography.css">
    <link rel="stylesheet" href="/assets/css/layout.css">
    <link rel="stylesheet" href="/assets/css/components.css">
    <link rel="stylesheet" href="/assets/css/workbenches.css">
    <link rel="stylesheet" href="/assets/css/responsive.css">
</head>
<body>
<div class="ts-shell" id="tsShell">
    <aside class="ts-sidebar" aria-label="Primary Sidebar Navigation">
        <a href="/dashboard" class="ts-brand" aria-label="ThreatSuite SOC Dashboard">
            <img src="/assets/images/ts-icon.png" alt="" class="ts-brand-icon-img" aria-hidden="true">
            <span class="ts-brand-text">
                <img src="/assets/images/ts-text-logo.png" alt="ThreatSuite" class="ts-brand-wordmark-img ts-logo-light">
                <img src="/assets/images/ts-text-logo-dark.png" alt="ThreatSuite" class="ts-brand-wordmark-img ts-logo-dark">
            </span>
        </a>

        <div class="ts-org-switcher-box">
            <div class="ts-subtle small mb-1">Tenant Scope</div>
            <?php if (count($auth->organizations) > 1): ?>
                <form method="post" action="/organization/switch" class="d-flex gap-1">
                    <?= $view->csrfField() ?>
                    <label for="orgSwitcherSelect" class="visually-hidden">Switch active organization</label>
                    <select id="orgSwitcherSelect" name="organization_id" class="form-select form-select-sm" data-ts-auto-submit="1">
                        <?php foreach ($auth->organizations as $orgOpt): ?>
                            <option value="<?= (int) $orgOpt['id'] ?>" <?= ((int) $orgOpt['id'] === $auth->organizationId) ? 'selected' : '' ?>>
                                <?= $view->e($orgOpt['name']) ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </form>
            <?php else: ?>
                <div class="fw-semibold small text-truncate" title="<?= $view->e($auth->organizationName) ?>">
                    <?= $view->e($auth->organizationName) ?>
                </div>
            <?php endif; ?>
        </div>

        <nav class="ts-nav-scroll" aria-label="Workbench Navigation">
            <div class="ts-nav-section-title">Home</div>
            <a href="/dashboard" class="ts-nav-link <?= $isActive('/dashboard') ?>" title="SOC Dashboard">
                <i data-lucide="layout-dashboard" width="16" height="16" aria-hidden="true"></i>
                <span class="ts-nav-label">SOC Dashboard</span>
            </a>

            <?php if ($auth->hasPermission('cases.read')): ?>
                <div class="ts-nav-section-title">Investigations</div>
                <a href="/cases" class="ts-nav-link <?= $isActive('/cases') ?: $isActive('/evidence') ?>" title="Cases &amp; Evidence">
                    <i data-lucide="folder-open" width="16" height="16" aria-hidden="true"></i>
                    <span class="ts-nav-label">Cases &amp; Evidence</span>
                </a>
                <a href="/findings" class="ts-nav-link <?= $isActive('/findings') ?>" title="Unified Findings">
                    <i data-lucide="shield-alert" width="16" height="16" aria-hidden="true"></i>
                    <span class="ts-nav-label">Unified Findings</span>
                </a>
                <a href="/relationships" class="ts-nav-link <?= $isActive('/relationships') ?>" title="Relationship Explorer">
                    <i data-lucide="network" width="16" height="16" aria-hidden="true"></i>
                    <span class="ts-nav-label">Relationships</span>
                </a>
                <a href="/correlations" class="ts-nav-link <?= $isActive('/correlations') ?>" title="Correlation Explorer">
                    <i data-lucide="git-merge" width="16" height="16" aria-hidden="true"></i>
                    <span class="ts-nav-label">Correlation Explorer</span>
                </a>
                <a href="/timeline" class="ts-nav-link <?= $isActive('/timeline') ?>" title="Investigation Timeline">
                    <i data-lucide="activity" width="16" height="16" aria-hidden="true"></i>
                    <span class="ts-nav-label">Investigation Timeline</span>
                </a>
                <a href="/search/saved" class="ts-nav-link <?= $isActive('/search/saved') ?>" title="Saved Searches">
                    <i data-lucide="bookmark" width="16" height="16" aria-hidden="true"></i>
                    <span class="ts-nav-label">Saved Searches</span>
                </a>
            <?php endif; ?>

            <?php if ($auth->hasAnyPermission('analysis.run', 'cases.read', 'iocs.read')): ?>
                <div class="ts-nav-section-title">Workbenches</div>
                <?php if ($auth->hasPermission('cases.read')): ?>
                    <a href="/envelopex" class="ts-nav-link <?= $isActive('/envelopex') ?>" title="EnvelopeX">
                        <i data-lucide="mail" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">EnvelopeX</span>
                    </a>
                    <a href="/logsleuth" class="ts-nav-link <?= $isActive('/logsleuth') ?>" title="LogSleuth">
                        <i data-lucide="terminal" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">LogSleuth</span>
                    </a>
                <?php endif; ?>
                <?php if ($auth->hasPermission('iocs.read')): ?>
                    <a href="/iocs" class="ts-nav-link <?= $isActive('/iocs') ?>" title="IOCVault">
                        <i data-lucide="database" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">IOCVault</span>
                    </a>
                <?php endif; ?>
                <?php if ($auth->hasPermission('cases.read')): ?>
                    <a href="/urlscope" class="ts-nav-link <?= $isActive('/urlscope') ?>" title="URLScope">
                        <i data-lucide="link" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">URLScope</span>
                    </a>
                    <a href="/dnsscope" class="ts-nav-link <?= $isActive('/dnsscope') ?>" title="DNSScope">
                        <i data-lucide="globe" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">DNSScope</span>
                    </a>
                <?php endif; ?>
            <?php endif; ?>

            <?php if ($auth->hasPermission('cases.read') && $auth->hasPermission('reports.read')): ?>
                <div class="ts-nav-section-title">Reporting</div>
                <a href="/reports" class="ts-nav-link <?= $isActive('/reports') ?>" title="Investigation Reports">
                    <i data-lucide="file-bar-chart-2" width="16" height="16" aria-hidden="true"></i>
                    <span class="ts-nav-label">Investigation Reports</span>
                </a>
                <a href="/reports#report-history" class="ts-nav-link" title="Report History">
                    <i data-lucide="history" width="16" height="16" aria-hidden="true"></i>
                    <span class="ts-nav-label">Report History</span>
                </a>
            <?php endif; ?>

            <?php if ($auth->hasAnyPermission('organization.read', 'users.read', 'roles.read', 'audit.read', 'enrichment.configure')): ?>
                <div class="ts-nav-section-title">Administration</div>
                <?php if ($auth->hasPermission('organization.read')): ?>
                    <a href="/admin/organization" class="ts-nav-link <?= $isActive('/admin/organization') ?>" title="Organization Profile">
                        <i data-lucide="building-2" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">Organization Profile</span>
                    </a>
                <?php endif; ?>
                <?php if ($auth->hasPermission('users.read')): ?>
                    <a href="/admin/users" class="ts-nav-link <?= $isActive('/admin/users') ?>" title="User Management">
                        <i data-lucide="users" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">User Management</span>
                    </a>
                <?php endif; ?>
                <?php if ($auth->hasPermission('roles.read')): ?>
                    <a href="/admin/roles" class="ts-nav-link <?= $isActive('/admin/roles') ?>" title="Roles &amp; Permissions">
                        <i data-lucide="key-round" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">Roles &amp; Permissions</span>
                    </a>
                <?php endif; ?>
                <?php if ($auth->hasPermission('audit.read')): ?>
                    <a href="/admin/audit" class="ts-nav-link <?= $isActive('/admin/audit') ?>" title="Activity Audit">
                        <i data-lucide="clipboard-list" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">Activity Audit</span>
                    </a>
                <?php endif; ?>
                <?php if ($auth->hasPermission('enrichment.configure') || $auth->hasPermission('organization.read')): ?>
                    <a href="/admin/providers" class="ts-nav-link <?= $isActive('/admin/providers') ?>" title="External Providers">
                        <i data-lucide="sliders-horizontal" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">External Providers</span>
                    </a>
                    <a href="/admin/rules" class="ts-nav-link <?= $isActive('/admin/rules') ?>" title="Detection Rules">
                        <i data-lucide="list-checks" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">Detection Rules</span>
                    </a>
                    <a href="/admin/retention" class="ts-nav-link <?= $isActive('/admin/retention') ?>" title="Retention Preview">
                        <i data-lucide="archive" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">Retention Preview</span>
                    </a>
                    <a href="/admin/health" class="ts-nav-link <?= $isActive('/admin/health') ?>" title="Operational Health">
                        <i data-lucide="heart-pulse" width="16" height="16" aria-hidden="true"></i>
                        <span class="ts-nav-label">Operational Health</span>
                    </a>
                <?php endif; ?>
            <?php endif; ?>
        </nav>

        <div class="ts-sidebar-footer">
            <a href="/account" class="ts-nav-link <?= $isActive('/account') ?>" title="Account &amp; Security">
                <i data-lucide="settings" width="16" height="16" aria-hidden="true"></i>
                <span class="ts-nav-label">Account &amp; Security</span>
            </a>
        </div>
    </aside>
    <div class="ts-mobile-backdrop d-lg-none" id="tsSidebarBackdrop" aria-hidden="true"></div>

    <div class="ts-main-col">
        <header class="ts-topbar">
            <div class="d-flex align-items-center gap-2 min-w-0">
                <button type="button" class="btn btn-secondary btn-xs" id="tsSidebarToggle" aria-label="Toggle navigation sidebar" aria-expanded="true">
                    <i data-lucide="menu" width="14" height="14" aria-hidden="true"></i>
                </button>
                <nav class="ts-breadcrumb" aria-label="Breadcrumb">
                    <a href="/dashboard" class="fw-semibold">ThreatSuite</a>
                    <?php $bcCount = count($breadcrumbs); ?>
                    <?php foreach ($breadcrumbs as $idx => $bc): ?>
                        <span aria-hidden="true" class="ts-subtle">/</span>
                        <?php if ($idx === $bcCount - 1): ?>
                            <span class="ts-breadcrumb-current text-truncate"><?= $view->e($bc['label']) ?></span>
                        <?php else: ?>
                            <a href="<?= $view->e($bc['url']) ?>"><?= $view->e($bc['label']) ?></a>
                        <?php endif; ?>
                    <?php endforeach; ?>
                </nav>
            </div>

            <div class="d-flex align-items-center gap-2">
                <?php if ($auth->hasAnyPermission('cases.read', 'iocs.read')): ?>
                    <form method="get" action="/search" class="ts-topbar-search d-none d-md-block" role="search">
                        <label for="tsGlobalSearchInput" class="visually-hidden">Global search across cases and indicators</label>
                        <i data-lucide="search" width="13" height="13" class="ts-topbar-search-icon" aria-hidden="true"></i>
                        <input id="tsGlobalSearchInput" type="search" name="q" value="<?= $view->e((string) ($_GET['q'] ?? '')) ?>" class="form-control form-control-sm ts-topbar-search-input" placeholder="Search cases, IOCs, hashes...">
                    </form>
                <?php endif; ?>

                <?php if ($auth->hasPermission('cases.read')): ?>
                    <div class="dropdown">
                        <button type="button" class="btn btn-secondary btn-xs" data-bs-toggle="dropdown" aria-expanded="false" aria-label="Correlation notifications">
                            <i data-lucide="bell" width="14" height="14" aria-hidden="true"></i>
                            <?php if ((int) $navAlerts['count'] > 0): ?>
                                <span class="ts-notif-badge"><?= (int) $navAlerts['count'] ?></span>
                            <?php endif; ?>
                        </button>
                        <div class="dropdown-menu dropdown-menu-end ts-notification-menu p-0">
                            <div class="px-3 py-2 border-bottom d-flex justify-content-between align-items-center">
                                <span class="fw-semibold small">Correlation Alerts</span>
                                <span class="ts-subtle small ts-num"><?= (int) $navAlerts['count'] ?> pending review</span>
                            </div>
                            <?php if (empty($navAlerts['items'])): ?>
                                <div class="px-3 py-3 text-center ts-muted small">No pending correlation matches.</div>
                            <?php else: ?>
                                <div class="list-group list-group-flush">
                                    <?php foreach ($navAlerts['items'] as $al): ?>
                                        <a href="/cases/<?= (int) $al['case_id'] ?>" class="dropdown-item flex-column align-items-start py-2 border-bottom">
                                            <div class="d-flex w-100 justify-content-between small">
                                                <span class="ts-mono fw-semibold"><?= $view->e($al['case_key']) ?></span>
                                                <span class="ts-subtle"><?= $view->e(strtoupper((string) $al['source_module'])) ?></span>
                                            </div>
                                            <div class="ts-mono small text-truncate w-100"><?= $view->e($al['normalized_value']) ?></div>
                                        </a>
                                    <?php endforeach; ?>
                                </div>
                            <?php endif; ?>
                            <div class="px-3 py-2 text-center d-flex justify-content-between">
                                <a href="/correlations?disposition=needs_review" class="small fw-semibold">Correlations</a>
                                <a href="/notifications" class="small fw-semibold">All Notifications</a>
                            </div>
                        </div>
                    </div>
                <?php endif; ?>

                <div class="dropdown">
                    <button type="button" class="btn btn-secondary btn-xs" data-bs-toggle="dropdown" aria-expanded="false" aria-label="Select theme appearance">
                        <span data-theme-indicator="dark"><i data-lucide="moon" width="14" height="14" aria-hidden="true"></i></span>
                        <span data-theme-indicator="light" class="d-none"><i data-lucide="sun" width="14" height="14" aria-hidden="true"></i></span>
                        <span data-theme-indicator="system" class="d-none"><i data-lucide="monitor" width="14" height="14" aria-hidden="true"></i></span>
                        <span id="tsThemeCurrentLabel" class="d-none d-xl-inline">Dark</span>
                    </button>
                    <ul class="dropdown-menu dropdown-menu-end">
                        <li>
                            <button type="button" class="dropdown-item justify-content-between" data-theme-choice="light">
                                <span class="d-inline-flex align-items-center gap-2"><i data-lucide="sun" width="14" height="14" aria-hidden="true"></i> Light</span>
                                <i data-lucide="check" width="13" height="13" class="ts-theme-check d-none" aria-hidden="true"></i>
                            </button>
                        </li>
                        <li>
                            <button type="button" class="dropdown-item justify-content-between" data-theme-choice="dark">
                                <span class="d-inline-flex align-items-center gap-2"><i data-lucide="moon" width="14" height="14" aria-hidden="true"></i> Dark</span>
                                <i data-lucide="check" width="13" height="13" class="ts-theme-check d-none" aria-hidden="true"></i>
                            </button>
                        </li>
                        <li>
                            <button type="button" class="dropdown-item justify-content-between" data-theme-choice="system">
                                <span class="d-inline-flex align-items-center gap-2"><i data-lucide="monitor" width="14" height="14" aria-hidden="true"></i> System</span>
                                <i data-lucide="check" width="13" height="13" class="ts-theme-check d-none" aria-hidden="true"></i>
                            </button>
                        </li>
                    </ul>
                </div>

                <div class="dropdown">
                    <button type="button" class="btn btn-secondary btn-xs" data-bs-toggle="dropdown" aria-expanded="false" aria-label="User profile menu">
                        <i data-lucide="user-check" width="14" height="14" aria-hidden="true"></i>
                        <span class="d-none d-sm-inline text-truncate ts-truncate-180"><?= $view->e($auth->fullName) ?></span>
                        <i data-lucide="chevron-down" width="12" height="12" aria-hidden="true"></i>
                    </button>
                    <div class="dropdown-menu dropdown-menu-end">
                        <div class="px-3 py-2 border-bottom">
                            <div class="fw-semibold small"><?= $view->e($auth->fullName) ?></div>
                            <div class="ts-muted small"><?= $view->e($auth->organizationName) ?></div>
                            <div class="ts-subtle small"><?= $view->e(implode(', ', $auth->roleNames)) ?></div>
                            <div class="ts-subtle small ts-num mt-1">TZ: <?= $view->e($auth->organizationTimezone) ?></div>
                        </div>
                        <a href="/account" class="dropdown-item">
                            <i data-lucide="settings" width="14" height="14" aria-hidden="true"></i>
                            <span>Account &amp; Security</span>
                        </a>
                        <div class="dropdown-divider my-1"></div>
                        <form method="post" action="/logout" class="px-2 py-1">
                            <?= $view->csrfField() ?>
                            <button type="submit" class="btn btn-danger btn-xs w-100 justify-content-center">
                                <i data-lucide="log-out" width="13" height="13" aria-hidden="true"></i>
                                <span>Sign out</span>
                            </button>
                        </form>
                    </div>
                </div>
            </div>
        </header>

        <main class="ts-content">
            <?= $content ?>
        </main>
    </div>
</div>

<div class="modal fade" id="tsConfirmModal" tabindex="-1" aria-labelledby="tsConfirmModalTitle" aria-hidden="true">
    <div class="modal-dialog modal-dialog-centered modal-sm">
        <div class="modal-content">
            <div class="modal-header py-2 px-3">
                <h2 class="modal-title fs-6 fw-semibold" id="tsConfirmModalTitle">Confirm Action</h2>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body small" id="tsConfirmModalBody">Are you sure you want to proceed?</div>
            <div class="modal-footer py-2 px-3">
                <button type="button" class="btn btn-secondary btn-sm" data-bs-dismiss="modal">Cancel</button>
                <button type="button" class="btn btn-danger btn-sm" id="tsConfirmModalBtn">Confirm</button>
            </div>
        </div>
    </div>
</div>

<script src="/assets/vendor/bootstrap/bootstrap.bundle.min.js"></script>
<script src="/assets/vendor/lucide/lucide.min.js"></script>
<script src="/assets/js/theme.js"></script>
<script src="/assets/js/app.js"></script>
</body>
</html>
