#!/usr/bin/env php
<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use ThreatSuite\Core\App;
use ThreatSuite\Modules\Audit\AuditRepository;
use ThreatSuite\Modules\Audit\AuditService;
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
use ThreatSuite\Modules\Evidence\EvidenceRepository;
use ThreatSuite\Modules\Evidence\EvidenceValidator;
use ThreatSuite\Modules\Evidence\EvidenceVaultService;
use ThreatSuite\Modules\IOCVault\IocRepository;
use ThreatSuite\Modules\Organization\OrganizationRepository;
use ThreatSuite\Modules\Organization\OrganizationService;
use ThreatSuite\Modules\Rbac\RbacRepository;
use ThreatSuite\Modules\Rbac\RbacService;
use ThreatSuite\Modules\Auth\UserRepository;

$basePath = dirname(__DIR__);
$app = new App($basePath);

$limit = 10;
foreach ($argv as $arg) {
    if (str_starts_with($arg, '--limit=')) {
        $limit = max(1, min(100, (int) substr($arg, 8)));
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
$submissions = new SubmissionRepository($app->db);
$webhooks = new WebhookService($app->db, $app->config);

$ingestion = new EmailIngestionService(
    $submissions,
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
    $webhooks
);

$jobs = $submissions->claimPendingJobs($limit, 'cli-worker-' . getmypid());
if ($jobs === []) {
    echo "No queued EnvelopeX jobs." . PHP_EOL;
    exit(0);
}

foreach ($jobs as $job) {
    echo sprintf("Processing job %s (submission #%d)...", $job['job_uid'], (int) $job['submission_id']) . PHP_EOL;
    try {
        $ingestion->executePipeline(
            (int) $job['submission_id'],
            (int) $job['organization_id'],
            (string) $job['job_uid'],
            null,
            null,
            true,
            $job['job_type'] === 'reprocess'
        );
        echo "  completed." . PHP_EOL;
    } catch (Throwable $e) {
        fwrite(STDERR, "  failed: " . $e->getMessage() . PHP_EOL);
    }
}
