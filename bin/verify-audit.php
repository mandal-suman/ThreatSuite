#!/usr/bin/env php
<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use ThreatSuite\Core\App;
use ThreatSuite\Modules\Audit\AuditChainVerifier;

$app = new App(dirname(__DIR__));
$rows = $app->db->fetchAll(
    'SELECT id, organization_id, prev_hash, event_hash FROM audit_logs ORDER BY id ASC LIMIT 50000'
);
$result = AuditChainVerifier::verifyChain($rows);

echo json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
exit($result['valid'] ? 0 : 1);
