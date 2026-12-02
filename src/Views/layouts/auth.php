<?php
/** @var \ThreatSuite\Core\View $view */
/** @var string $pageTitle */
/** @var string $content */
?>
<!DOCTYPE html>
<html lang="en" data-theme="dark" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= $view->e($pageTitle ?? 'ThreatSuite') ?></title>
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
    <div class="ts-auth-topbar dropdown">
        <button type="button" class="btn btn-secondary btn-xs" data-bs-toggle="dropdown" aria-expanded="false" aria-label="Select theme appearance">
            <span data-theme-indicator="dark"><i data-lucide="moon" width="14" height="14" aria-hidden="true"></i></span>
            <span data-theme-indicator="light" class="d-none"><i data-lucide="sun" width="14" height="14" aria-hidden="true"></i></span>
            <span data-theme-indicator="system" class="d-none"><i data-lucide="monitor" width="14" height="14" aria-hidden="true"></i></span>
            <span id="tsThemeCurrentLabel">Dark</span>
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

    <main class="ts-auth-shell">
        <?= $content ?>
    </main>
    <script src="/assets/vendor/bootstrap/bootstrap.bundle.min.js"></script>
    <script src="/assets/vendor/lucide/lucide.min.js"></script>
    <script src="/assets/js/theme.js"></script>
    <script src="/assets/js/app.js"></script>
</body>
</html>
