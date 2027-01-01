#!/usr/bin/env php
<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use ThreatSuite\Core\App;
use ThreatSuite\Modules\Audit\AuditRepository;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Auth\UserRepository;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Correlations\CorrelationRepository;
use ThreatSuite\Modules\Correlations\CorrelationService;
use ThreatSuite\Modules\EnvelopeX\AttachmentAnalysisService;
use ThreatSuite\Modules\EnvelopeX\AuthenticationService;
use ThreatSuite\Modules\EnvelopeX\BodyAnalysisService;
use ThreatSuite\Modules\EnvelopeX\ClassificationService;
use ThreatSuite\Modules\EnvelopeX\EmailIngestionService;
use ThreatSuite\Modules\EnvelopeX\EmailParserService;
use ThreatSuite\Modules\EnvelopeX\EnvelopeXRepository;
use ThreatSuite\Modules\EnvelopeX\HeaderAnalysisService;
use ThreatSuite\Modules\EnvelopeX\IndicatorExtractionService;
use ThreatSuite\Modules\EnvelopeX\SMTPTraceService;
use ThreatSuite\Modules\EnvelopeX\StaticInspectionService;
use ThreatSuite\Modules\EnvelopeX\SubmissionRepository;
use ThreatSuite\Modules\EnvelopeX\URLExtractionService;
use ThreatSuite\Modules\EnvelopeX\WebhookService;
use ThreatSuite\Modules\EnvelopeX\XHeaderAnalysisService;
use ThreatSuite\Modules\Evidence\EvidenceIntegrityService;
use ThreatSuite\Modules\Evidence\EvidenceRepository;
use ThreatSuite\Modules\Evidence\EvidenceValidator;
use ThreatSuite\Modules\Evidence\EvidenceVaultService;
use ThreatSuite\Modules\Findings\AnalysisRunService;
use ThreatSuite\Modules\Findings\FindingService;
use ThreatSuite\Modules\Findings\WorkbenchEmitter;
use ThreatSuite\Modules\IOCVault\IocRepository;
use ThreatSuite\Modules\Jobs\Handlers\EnvelopeXProcessJobHandler;
use ThreatSuite\Modules\Jobs\Handlers\EvidenceIntegrityJobHandler;
use ThreatSuite\Modules\Jobs\JobDispatcher;
use ThreatSuite\Modules\Jobs\JobRepository;
use ThreatSuite\Modules\Jobs\JobWorker;
use ThreatSuite\Modules\Organization\OrganizationRepository;
use ThreatSuite\Modules\Organization\OrganizationService;
use ThreatSuite\Modules\Rbac\RbacRepository;
use ThreatSuite\Modules\Rbac\RbacService;
use ThreatSuite\Modules\Relationships\RelationshipService;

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

$auditRepo = new AuditRepository($app->db);
$auditService = new AuditService($auditRepo, $app->logger);
$orgRepo = new OrganizationRepository($app->db);
$orgService = new OrganizationService($orgRepo, $auditService, $app->config);
$userRepo = new UserRepository($app->db);
$rbacRepo = new RbacRepository($app->db);
$rbacService = new RbacService($rbacRepo, $auditService, $app->db);
$caseRepo = new CaseRepository($app->db);
$caseService = new CaseService($caseRepo, $userRepo, $rbacService, $auditService);
$evidenceRepo = new EvidenceRepository($app->db);
$vault = new EvidenceVaultService($evidenceRepo, new EvidenceValidator(), $caseService, $caseRepo, $orgService, $orgRepo, $rbacService, $auditService, $app->config);
$iocRepo = new IocRepository($app->db);
$corrRepo = new CorrelationRepository($app->db);
$corrService = new CorrelationService($corrRepo, $iocRepo, $caseRepo, $rbacService, $auditService);
$emitter = new WorkbenchEmitter(
    new AnalysisRunService($app->db, $auditService),
    new FindingService($app->db, $rbacService, $auditService),
    new RelationshipService($app->db)
);
$ingestion = new EmailIngestionService(
    new SubmissionRepository($app->db),
    new EnvelopeXRepository($app->db),
    new EmailParserService(),
    new HeaderAnalysisService(),
    new XHeaderAnalysisService(),
    new SMTPTraceService(),
    new AuthenticationService(),
    new BodyAnalysisService(),
    new URLExtractionService(),
    new AttachmentAnalysisService(new StaticInspectionService(), $app->config),
    new IndicatorExtractionService(),
    new ClassificationService($app->db),
    $vault,
    $evidenceRepo,
    $caseService,
    $caseRepo,
    $orgRepo,
    $corrService,
    $rbacService,
    $auditService,
    $app->config,
    new WebhookService($app->db, $app->config),
    $emitter
);
$integrity = new EvidenceIntegrityService($app->db, $app->config, $auditService);

$workerId = gethostname() . '-' . getmypid();
$repo = new JobRepository($app->db);
$dispatcher = new JobDispatcher($repo, $auditService);
$dispatcher->registerHandler(new EvidenceIntegrityJobHandler($integrity));
$dispatcher->registerHandler(new EnvelopeXProcessJobHandler($ingestion));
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
