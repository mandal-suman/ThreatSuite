#!/usr/bin/env php
<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use ThreatSuite\Core\Config;
use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Rbac\RbacRepository;

$basePath = dirname(__DIR__);
$config = new Config($basePath);
$db = new Database((array) $config->get('database', []));
$rbac = new RbacRepository($db);

try {
    $rbac->seedSystemPermissionsAndRoles();
    echo "Seeded ThreatSuite system permissions and baseline roles." . PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR, "Seed failed: " . $e->getMessage() . PHP_EOL);
    exit(1);
}
