#!/usr/bin/env php
<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use ThreatSuite\Core\Config;
use ThreatSuite\Core\Database;
use ThreatSuite\Core\MigrationRunner;

$basePath = dirname(__DIR__);
$config = new Config($basePath);
$db = new Database((array) $config->get('database', []));
$runner = new MigrationRunner($db, $basePath . '/database/migrations');

$command = $argv[1] ?? 'up';

try {
    if ($command === 'status') {
        $applied = $runner->appliedVersions();
        $pending = array_map('basename', $runner->pendingFiles());
        echo "Applied migrations: " . count($applied) . PHP_EOL;
        foreach ($applied as $v) {
            echo "  [applied] {$v}" . PHP_EOL;
        }
        echo "Pending migrations: " . count($pending) . PHP_EOL;
        foreach ($pending as $v) {
            echo "  [pending] {$v}" . PHP_EOL;
        }
        exit(0);
    }

    if ($command === 'up') {
        $appliedNow = $runner->migrate();
        if ($appliedNow === []) {
            echo "Database schema is already up to date." . PHP_EOL;
        } else {
            foreach ($appliedNow as $v) {
                echo "Applied migration: {$v}" . PHP_EOL;
            }
        }
        exit(0);
    }

    fwrite(STDERR, "Unknown command '{$command}'. Use 'up' or 'status'." . PHP_EOL);
    exit(1);
} catch (Throwable $e) {
    fwrite(STDERR, "Migration failed: " . $e->getMessage() . PHP_EOL);
    exit(1);
}
