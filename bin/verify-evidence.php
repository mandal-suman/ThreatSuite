#!/usr/bin/env php
<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use ThreatSuite\Core\App;
use ThreatSuite\Modules\Audit\AuditRepository;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Evidence\EvidenceIntegrityService;

$app = new App(dirname(__DIR__));
$limit = 50;
foreach ($argv as $arg) {
    if (str_starts_with($arg, '--limit=')) {
        $limit = max(1, min(500, (int) substr($arg, 8)));
    }
}

$audit = new AuditService(new AuditRepository($app->db), $app->logger);
$verifier = new EvidenceIntegrityService($app->db, $app->config, $audit);
$stats = $verifier->verifyBatch($limit, 'cli-' . getmypid());

echo json_encode($stats, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
exit(($stats['mismatch'] > 0 || $stats['missing'] > 0) ? 1 : 0);
