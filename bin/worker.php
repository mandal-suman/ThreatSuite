#!/usr/bin/env php
<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use ThreatSuite\Core\App;
use ThreatSuite\Modules\Jobs\JobDispatcher;
use ThreatSuite\Modules\Jobs\JobRepository;
use ThreatSuite\Modules\Jobs\JobWorker;

$basePath = dirname(__DIR__);
$app = new App($basePath);

$limit = 10;
$queue = 'default';
$sleepSeconds = 0;
foreach ($argv as $arg) {
    if (str_starts_with($arg, '--limit=')) {
        $limit = max(1, min(100, (int) substr($arg, 8)));
    } elseif (str_starts_with($arg, '--queue=')) {
        $queue = preg_replace('/[^a-zA-Z0-9_-]/', '', substr($arg, 8)) ?: 'default';
    } elseif (str_starts_with($arg, '--sleep=')) {
        $sleepSeconds = max(0, min(60, (int) substr($arg, 8)));
    }
}

$workerId = gethostname() . '-' . getmypid();
$repo = new JobRepository($app->db);
$dispatcher = new JobDispatcher($repo);
$worker = new JobWorker($repo, $dispatcher, $app->logger);

do {
    $stats = $worker->runBatch($workerId, $queue, $limit);
    echo sprintf(
        "[%s] worker=%s queue=%s recovered=%d processed=%d succeeded=%d failed=%d dead_lettered=%d\n",
        gmdate('Y-m-d H:i:s'),
        $workerId,
        $queue,
        $stats['recovered'],
        $stats['processed'],
        $stats['succeeded'],
        $stats['failed'],
        $stats['dead_lettered']
    );
    if ($sleepSeconds > 0) {
        sleep($sleepSeconds);
    }
} while ($sleepSeconds > 0);
