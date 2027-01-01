<?php

declare(strict_types=1);

namespace ThreatSuite\Core;

use ThreatSuite\Core\Exceptions\AuthenticationException;
use ThreatSuite\Core\Exceptions\AuthorizationException;
use ThreatSuite\Core\Exceptions\HttpException;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Modules\Audit\AuditController;
use ThreatSuite\Modules\Audit\AuditRepository;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Auth\AuthController;
use ThreatSuite\Modules\Auth\AuthService;
use ThreatSuite\Modules\Auth\PasswordPolicy;
use ThreatSuite\Modules\Auth\UserRepository;
use ThreatSuite\Modules\Cases\CaseController;
use ThreatSuite\Modules\Cases\CaseLinkService;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Cases\CaseTaskService;
use ThreatSuite\Modules\Correlations\CorrelationController;
use ThreatSuite\Modules\Correlations\CorrelationRepository;
use ThreatSuite\Modules\Correlations\CorrelationService;
use ThreatSuite\Modules\Dashboard\DashboardController;
use ThreatSuite\Modules\Dashboard\HealthController;
use ThreatSuite\Modules\Dashboard\HealthService;
use ThreatSuite\Modules\Dashboard\NotificationController;
use ThreatSuite\Modules\Dashboard\NotificationService;
use ThreatSuite\Modules\Dashboard\SavedSearchController;
use ThreatSuite\Modules\Dashboard\SavedSearchService;
use ThreatSuite\Modules\Evidence\RetentionController;
use ThreatSuite\Modules\Evidence\RetentionService;
use ThreatSuite\Modules\Findings\AnalysisRunService;
use ThreatSuite\Modules\Findings\FindingController;
use ThreatSuite\Modules\Findings\FindingService;
use ThreatSuite\Modules\Findings\WorkbenchEmitter;
use ThreatSuite\Modules\IOCVault\IocWatchlistService;
use ThreatSuite\Modules\Jobs\JobRepository;
use ThreatSuite\Modules\Relationships\RelationshipController;
use ThreatSuite\Modules\Relationships\RelationshipService;
use ThreatSuite\Modules\Rules\RulesController;
use ThreatSuite\Modules\Rules\RuleSuppressionService;
use ThreatSuite\Modules\DNSScope\DnsResolverService;
use ThreatSuite\Modules\DNSScope\DnsScopeController;
use ThreatSuite\Modules\DNSScope\DnsScopeRepository;
use ThreatSuite\Modules\DNSScope\DnsScopeService;
use ThreatSuite\Modules\EnvelopeX\AttachmentAnalysisService;
use ThreatSuite\Modules\EnvelopeX\AuthenticationService;
use ThreatSuite\Modules\EnvelopeX\BodyAnalysisService;
use ThreatSuite\Modules\EnvelopeX\ClassificationService;
use ThreatSuite\Modules\EnvelopeX\EmailConnectorService;
use ThreatSuite\Modules\EnvelopeX\EmailHistoryService;
use ThreatSuite\Modules\EnvelopeX\EmailIngestionService;
use ThreatSuite\Modules\EnvelopeX\EmailParserService;
use ThreatSuite\Modules\EnvelopeX\EmailReportService;
use ThreatSuite\Modules\EnvelopeX\EnvelopeXController;
use ThreatSuite\Modules\EnvelopeX\EnvelopeXParser;
use ThreatSuite\Modules\EnvelopeX\EnvelopeXRepository;
use ThreatSuite\Modules\EnvelopeX\EnvelopeXService;
use ThreatSuite\Modules\EnvelopeX\HeaderAnalysisService;
use ThreatSuite\Modules\EnvelopeX\IndicatorExtractionService;
use ThreatSuite\Modules\EnvelopeX\ResolutionService;
use ThreatSuite\Modules\EnvelopeX\SMTPTraceService;
use ThreatSuite\Modules\EnvelopeX\StaticInspectionService;
use ThreatSuite\Modules\EnvelopeX\SubmissionRepository;
use ThreatSuite\Modules\EnvelopeX\ThreatEnrichmentService;
use ThreatSuite\Modules\EnvelopeX\URLExtractionService;
use ThreatSuite\Modules\EnvelopeX\WebhookService;
use ThreatSuite\Modules\EnvelopeX\XHeaderAnalysisService;
use ThreatSuite\Modules\Evidence\EvidenceController;
use ThreatSuite\Modules\Evidence\EvidenceRepository;
use ThreatSuite\Modules\Evidence\EvidenceValidator;
use ThreatSuite\Modules\Evidence\EvidenceVaultService;
use ThreatSuite\Modules\IOCVault\IocRepository;
use ThreatSuite\Modules\IOCVault\IocVaultController;
use ThreatSuite\Modules\IOCVault\IocVaultService;
use ThreatSuite\Modules\LogSleuth\LogSleuthController;
use ThreatSuite\Modules\LogSleuth\LogSleuthParser;
use ThreatSuite\Modules\LogSleuth\LogSleuthRepository;
use ThreatSuite\Modules\LogSleuth\LogSleuthService;
use ThreatSuite\Modules\Organization\OrganizationController;
use ThreatSuite\Modules\Organization\OrganizationRepository;
use ThreatSuite\Modules\Organization\OrganizationService;
use ThreatSuite\Modules\Providers\EnrichmentService;
use ThreatSuite\Modules\Providers\ProviderController;
use ThreatSuite\Modules\Providers\ProviderRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacController;
use ThreatSuite\Modules\Rbac\RbacRepository;
use ThreatSuite\Modules\Rbac\RbacService;
use ThreatSuite\Modules\Reports\ReportController;
use ThreatSuite\Modules\Reports\ReportRepository;
use ThreatSuite\Modules\Reports\ReportService;
use ThreatSuite\Modules\URLScope\SsrfGuard;
use ThreatSuite\Modules\URLScope\UrlRedirectInspector;
use ThreatSuite\Modules\URLScope\UrlScopeController;
use ThreatSuite\Modules\URLScope\UrlScopeRepository;
use ThreatSuite\Modules\URLScope\UrlScopeService;

final class App
{
    public readonly Config $config;
    public readonly Database $db;
    public readonly Logger $logger;
    public readonly SessionManager $sessions;
    public readonly CsrfProtection $csrf;
    public readonly View $view;

    public function __construct(string $basePath, ?Database $database = null)
    {
        date_default_timezone_set('UTC');
        $this->config = new Config($basePath);
        $this->db = $database ?? new Database((array) $this->config->get('database', []));
        $this->logger = new Logger($this->config->resolvePath((string) $this->config->get('app.storage.logs', 'storage/logs')));
        $this->sessions = new SessionManager($this->db, (array) $this->config->get('security.session', []));
        $this->csrf = new CsrfProtection();
        $this->view = new View($this->config->basePath('src/Views'), $this->csrf);
    }

    public function handle(Request $request): Response
    {
        $this->sessions->start($request->isHttps());

        try {
            $this->csrf->verifyRequest($request);
            $router = new Router();
            $this->registerRoutes($router);
            return $router->dispatch($request);
        } catch (AuthenticationException $e) {
            if ($request->isAjax()) {
                return Response::json(['error' => $e->getMessage(), 'code' => $e->errorCode()], 401);
            }
            $this->sessions->flash('error', $e->getMessage());
            return Response::redirect('/login');
        } catch (AuthorizationException $e) {
            if ($request->isAjax()) {
                return Response::json(['error' => $e->getMessage(), 'code' => $e->errorCode()], 403);
            }
            return Response::html($this->view->render('errors/403', [
                'pageTitle' => 'Access Denied — ThreatSuite',
                'message' => $e->getMessage(),
            ], $this->viewHasAuthContext() ? 'layouts/app' : 'layouts/auth'), 403);
        } catch (NotFoundException $e) {
            if ($request->isAjax()) {
                return Response::json(['error' => $e->getMessage(), 'code' => $e->errorCode()], 404);
            }
            return Response::html($this->view->render('errors/404', [
                'pageTitle' => 'Not Found — ThreatSuite',
                'message' => $e->getMessage(),
            ], $this->viewHasAuthContext() ? 'layouts/app' : 'layouts/auth'), 404);
        } catch (HttpException $e) {
            if ($request->isAjax()) {
                return Response::json(['error' => $e->getMessage(), 'code' => $e->errorCode()], $e->statusCode());
            }
            return Response::html($this->view->render('errors/500', [
                'pageTitle' => 'Error — ThreatSuite',
                'message' => $e->getMessage(),
            ], 'layouts/auth'), $e->statusCode());
        } catch (\Throwable $e) {
            $this->logger->error('Unhandled application exception', [
                'request_id' => $request->requestId(),
                'path' => $request->path(),
                'exception' => get_class($e),
                'message' => $e->getMessage(),
            ]);
            if ($request->isAjax()) {
                return Response::json(['error' => 'An unexpected internal error occurred.', 'request_id' => $request->requestId()], 500);
            }
            return Response::html($this->view->render('errors/500', [
                'pageTitle' => 'System Error — ThreatSuite',
                'message' => 'An unexpected error occurred. Reference ID: ' . $request->requestId(),
            ], 'layouts/auth'), 500);
        }
    }

    private ?AuthContext $resolvedContext = null;

    private function viewHasAuthContext(): bool
    {
        return $this->resolvedContext !== null;
    }

    private function registerRoutes(Router $router): void
    {
        $auditRepo = new AuditRepository($this->db);
        $auditService = new AuditService($auditRepo, $this->logger);
        $orgRepo = new OrganizationRepository($this->db);
        $orgService = new OrganizationService($orgRepo, $auditService, $this->config);
        $userRepo = new UserRepository($this->db);
        $rbacRepo = new RbacRepository($this->db);
        $rbacService = new RbacService($rbacRepo, $auditService, $this->db);
        $passwordPolicy = new PasswordPolicy((array) $this->config->get('security.password', []));
        $authService = new AuthService($userRepo, $rbacRepo, $rbacService, $passwordPolicy, $this->sessions, $auditService, $this->config);

        $caseRepo = new CaseRepository($this->db);
        $caseService = new CaseService($caseRepo, $userRepo, $rbacService, $auditService);
        $evidenceRepo = new EvidenceRepository($this->db);
        $evidenceValidator = new EvidenceValidator();
        $evidenceService = new EvidenceVaultService($evidenceRepo, $evidenceValidator, $caseService, $caseRepo, $orgService, $orgRepo, $rbacService, $auditService, $this->config);

        $iocRepo = new IocRepository($this->db);
        $iocVaultService = new IocVaultService($iocRepo, $caseService, $rbacService, $auditService);
        $corrRepo = new CorrelationRepository($this->db);
        $corrService = new CorrelationService($corrRepo, $iocRepo, $caseRepo, $rbacService, $auditService);

        $findingService = new FindingService($this->db, $rbacService, $auditService);
        $relationshipService = new RelationshipService($this->db);
        $analysisRunService = new AnalysisRunService($this->db, $auditService);
        $workbenchEmitter = new WorkbenchEmitter($analysisRunService, $findingService, $relationshipService);

        $envelopeXRepo = new EnvelopeXRepository($this->db);
        $envelopeXService = new EnvelopeXService(new EnvelopeXParser(), $envelopeXRepo, $evidenceService, $evidenceRepo, $caseService, $caseRepo, $iocVaultService, $corrService, $rbacService, $auditService, $this->config);

        $logSleuthRepo = new LogSleuthRepository($this->db);
        $logSleuthService = new LogSleuthService(new LogSleuthParser(), $logSleuthRepo, $envelopeXRepo, $evidenceService, $evidenceRepo, $caseService, $caseRepo, $iocVaultService, $corrService, $rbacService, $auditService, $this->config, $workbenchEmitter);

        $providerRepo = new ProviderRepository($this->db);
        $enrichmentService = new EnrichmentService($providerRepo, $rbacService, $auditService, $this->config, null, null, $relationshipService);

        $submissionsRepo = new SubmissionRepository($this->db);
        $dnsResolverService = new DnsResolverService();
        $exBodyAnalyzer = new BodyAnalysisService();
        $exClassifier = new ClassificationService($this->db);
        $exWebhooks = new WebhookService($this->db, $this->config);
        $exConnectors = new EmailConnectorService($this->db, $this->config);
        $exIngestion = new EmailIngestionService(
            $submissionsRepo,
            $envelopeXRepo,
            new EmailParserService(),
            new HeaderAnalysisService(),
            new XHeaderAnalysisService(),
            new SMTPTraceService($dnsResolverService),
            new AuthenticationService(null, $dnsResolverService),
            $exBodyAnalyzer,
            new URLExtractionService(),
            new AttachmentAnalysisService(new StaticInspectionService(), $this->config),
            new IndicatorExtractionService(),
            $exClassifier,
            $evidenceService,
            $evidenceRepo,
            $caseService,
            $caseRepo,
            $orgRepo,
            $corrService,
            $rbacService,
            $auditService,
            $this->config,
            $exWebhooks,
            $workbenchEmitter
        );
        $exThreatIntel = new ThreatEnrichmentService($this->db, $submissionsRepo, $iocRepo, $providerRepo, $enrichmentService, $caseService, $rbacService);
        $exResolution = new ResolutionService($this->db, $submissionsRepo, $caseService, $caseRepo, $userRepo, $iocVaultService, $rbacService, $auditService, $exWebhooks);
        $exReports = new EmailReportService($this->db, $submissionsRepo, $corrRepo, $caseService, $rbacService, $auditService, $exWebhooks);
        $exHistory = new EmailHistoryService($this->db);

        $urlRepo = new UrlScopeRepository($this->db);
        $urlService = new UrlScopeService($urlRepo, new UrlRedirectInspector(new SsrfGuard()), $caseService, $caseRepo, $iocVaultService, $corrService, $rbacService, $auditService, $workbenchEmitter);

        $dnsRepo = new DnsScopeRepository($this->db);
        $dnsService = new DnsScopeService(new DnsResolverService(), $dnsRepo, $providerRepo, $caseService, $caseRepo, $iocVaultService, $corrService, $rbacService, $auditService, $workbenchEmitter);

        $reportRepo = new ReportRepository($this->db);
        $reportService = new ReportService($reportRepo, $caseService, $caseRepo, $evidenceRepo, $iocRepo, $corrRepo, $envelopeXRepo, $logSleuthRepo, $urlRepo, $dnsRepo, $rbacService, $auditService);

        $authController = new AuthController($authService, $userRepo, $orgRepo, $orgService, $rbacRepo, $passwordPolicy, $this->sessions, $auditService, $this->view);
        $dashboardController = new DashboardController($caseRepo, $iocRepo, $corrRepo, $auditService, $this->view);
        $jobRepo = new JobRepository($this->db);
        $healthController = new HealthController(new HealthService($this->db, $this->config, $jobRepo), $rbacService, $this->view);
        $findingController = new FindingController($findingService, $rbacService, $this->sessions, $this->view);
        $relationshipController = new RelationshipController($relationshipService, $rbacService, $this->view);
        $caseTaskService = new CaseTaskService($this->db, $caseService, $auditService);
        $caseLinkService = new CaseLinkService($this->db);
        $caseController = new CaseController($caseService, $caseRepo, $evidenceRepo, $iocRepo, $corrRepo, $reportRepo, $userRepo, $rbacService, $this->sessions, $this->view, $caseTaskService, $caseLinkService, $findingService, $relationshipService, $this->db);
        $evidenceController = new EvidenceController($evidenceService, $this->sessions, $this->view);
        $iocController = new IocVaultController($iocVaultService, $iocRepo, $caseRepo, $providerRepo, $rbacService, $this->sessions, $this->view, new IocWatchlistService($this->db), $this->db, $enrichmentService);
        $savedSearchController = new SavedSearchController(new SavedSearchService($this->db), $this->db, $rbacService, $this->sessions, $this->view);
        $notificationController = new NotificationController(new NotificationService($this->db), $this->db, $this->sessions, $this->view);
        $rulesController = new RulesController(new RuleSuppressionService($this->db, $rbacService, $auditService), $this->db, $rbacService, $this->sessions, $this->view);
        $retentionController = new RetentionController(new RetentionService($this->db), $rbacService, $this->view);
        $envelopeXController = new EnvelopeXController(
            $exIngestion,
            $submissionsRepo,
            $exHistory,
            $exBodyAnalyzer,
            $exClassifier,
            $exThreatIntel,
            $exResolution,
            $exReports,
            $exConnectors,
            $exWebhooks,
            $envelopeXService,
            $envelopeXRepo,
            $evidenceRepo,
            $caseRepo,
            $caseService,
            $corrRepo,
            $userRepo,
            $rbacService,
            $auditService,
            $this->db,
            $this->config,
            $this->sessions,
            $this->view
        );
        $logSleuthController = new LogSleuthController($logSleuthService, $logSleuthRepo, $caseRepo, $caseService, $corrRepo, $rbacService, $this->sessions, $this->view);
        $urlController = new UrlScopeController($urlService, $urlRepo, $caseRepo, $caseService, $providerRepo, $rbacService, $this->sessions, $this->view);
        $dnsController = new DnsScopeController($dnsService, $dnsRepo, $caseRepo, $caseService, $rbacService, $this->sessions, $this->view);
        $providerController = new ProviderController($enrichmentService, $providerRepo, $rbacService, $this->sessions, $this->view);
        $reportController = new ReportController($reportService, $reportRepo, $caseRepo, $rbacService, $auditService, $this->sessions, $this->view);
        $corrController = new CorrelationController($corrService, $corrRepo, $caseRepo, $rbacService, $this->sessions, $this->view);
        $orgController = new OrganizationController($orgService, $orgRepo, $userRepo, $rbacRepo, $rbacService, $this->sessions, $auditService, $this->config, $this->view);
        $rbacController = new RbacController($rbacRepo, $rbacService, $userRepo, $authService, $auditService, $this->sessions, $this->view);
        $auditController = new AuditController($auditService, $userRepo, $rbacService, $this->view, $this->db);

        $requireAuth = function (Request $request) use ($rbacService, $corrRepo): AuthContext {
            $sessionRow = $this->sessions->validateActiveSession();
            if ($sessionRow === null) {
                throw new AuthenticationException('Your session has expired or is invalid. Please sign in.');
            }
            $ctx = $rbacService->resolveAuthContext($sessionRow);
            if ($ctx === null || $ctx->organizationId === null) {
                $this->sessions->logout();
                throw new AuthenticationException('No active organization context is available.');
            }
            $this->resolvedContext = $ctx;
            $navAlerts = $ctx->hasPermission('cases.read')
                ? $corrRepo->getNeedsReviewSummary((int) $ctx->organizationId, 5)
                : ['count' => 0, 'items' => []];

            $this->view->share([
                'auth' => $ctx,
                'currentPath' => $request->path(),
                'navAlerts' => $navAlerts,
            ]);
            return $ctx;
        };

        $wrap = static fn (callable $fn) => function (Request $req, array $params = []) use ($requireAuth, $fn): Response {
            $ctx = $requireAuth($req);
            return $fn($req, $ctx, $params);
        };

        // Public / Auth routes
        $router->get('/', static fn () => Response::redirect('/dashboard'));
        $router->get('/login', static fn (Request $r) => $authController->showLogin($r));
        $router->post('/login', static fn (Request $r) => $authController->handleLogin($r));
        $router->get('/setup', static fn (Request $r) => $authController->showFirstRunSetup($r));
        $router->post('/setup', static fn (Request $r) => $authController->handleFirstRunSetup($r));
        $router->get('/forgot-password', static fn (Request $r) => $authController->showForgotPassword($r));
        $router->post('/forgot-password', static fn (Request $r) => $authController->handleForgotPassword($r));
        $router->get('/reset-password', static fn (Request $r) => $authController->showResetPassword($r));
        $router->post('/reset-password', static fn (Request $r) => $authController->handleResetPassword($r));
        $router->get('/accept-invite', static fn (Request $r) => $authController->showAcceptInvite($r));
        $router->post('/accept-invite', static fn (Request $r) => $authController->handleAcceptInvite($r));

        $router->post('/logout', function (Request $r) use ($rbacService, $authController): Response {
            $sessionRow = $this->sessions->validateActiveSession();
            $ctx = $sessionRow !== null ? $rbacService->resolveAuthContext($sessionRow) : null;
            return $authController->logout($r, $ctx);
        });

        // Authenticated Workbench Routes
        $router->get('/dashboard', $wrap(static fn (Request $r, AuthContext $c) => $dashboardController->index($r, $c)));
        $router->get('/search', $wrap(static fn (Request $r, AuthContext $c) => $dashboardController->search($r, $c)));
        $router->get('/search/saved', $wrap(static fn (Request $r, AuthContext $c) => $savedSearchController->index($r, $c)));
        $router->post('/search/saved', $wrap(static fn (Request $r, AuthContext $c) => $savedSearchController->store($r, $c)));
        $router->post('/search/saved/{uid}/delete', $wrap(static fn (Request $r, AuthContext $c, array $p) => $savedSearchController->delete($r, $c, $p)));
        $router->get('/notifications', $wrap(static fn (Request $r, AuthContext $c) => $notificationController->index($r, $c)));
        $router->post('/notifications/{uid}/read', $wrap(static fn (Request $r, AuthContext $c, array $p) => $notificationController->markRead($r, $c, $p)));
        $router->get('/timeline', $wrap(static fn (Request $r, AuthContext $c) => $caseController->timeline($r, $c)));

        // Account & Session Inventory
        $router->get('/account', $wrap(static fn (Request $r, AuthContext $c) => $authController->showAccount($r, $c)));
        $router->post('/account/sessions/{id}/revoke', $wrap(static fn (Request $r, AuthContext $c, array $p) => $authController->revokeSession($r, $c, $p)));

        // Organization switching & safe logo delivery
        $router->post('/organization/switch', $wrap(static fn (Request $r, AuthContext $c) => $orgController->switchOrganization($r, $c)));
        $router->get('/organization/logo', $wrap(static fn (Request $r, AuthContext $c) => $orgController->serveLogo($r, $c)));

        // Cases & Evidence Vault
        $router->get('/cases', $wrap(static fn (Request $r, AuthContext $c) => $caseController->index($r, $c)));
        $router->get('/cases/new', $wrap(static fn (Request $r, AuthContext $c) => $caseController->createForm($r, $c)));
        $router->post('/cases', $wrap(static fn (Request $r, AuthContext $c) => $caseController->store($r, $c)));
        $router->get('/cases/{id}', $wrap(static fn (Request $r, AuthContext $c, array $p) => $caseController->show($r, $c, $p)));
        $router->post('/cases/{id}/status', $wrap(static fn (Request $r, AuthContext $c, array $p) => $caseController->updateStatus($r, $c, $p)));
        $router->post('/cases/{id}/tasks', $wrap(static fn (Request $r, AuthContext $c, array $p) => $caseController->addTask($r, $c, $p)));
        $router->post('/cases/{id}/tasks/template', $wrap(static fn (Request $r, AuthContext $c, array $p) => $caseController->applyTaskTemplate($r, $c, $p)));
        $router->post('/cases/{id}/tasks/{task_uid}/status', $wrap(static fn (Request $r, AuthContext $c, array $p) => $caseController->updateTaskStatus($r, $c, $p)));
        $router->post('/cases/{id}/links', $wrap(static fn (Request $r, AuthContext $c, array $p) => $caseController->addCaseLink($r, $c, $p)));
        $router->post('/cases/{id}/severity', $wrap(static fn (Request $r, AuthContext $c, array $p) => $caseController->updateSeverity($r, $c, $p)));
        $router->post('/cases/{id}/assign', $wrap(static fn (Request $r, AuthContext $c, array $p) => $caseController->assignLead($r, $c, $p)));
        $router->post('/cases/{id}/members', $wrap(static fn (Request $r, AuthContext $c, array $p) => $caseController->addMember($r, $c, $p)));
        $router->post('/cases/{id}/notes', $wrap(static fn (Request $r, AuthContext $c, array $p) => $caseController->addNote($r, $c, $p)));
        $router->post('/cases/{id}/notes/{note_id}', $wrap(static fn (Request $r, AuthContext $c, array $p) => $caseController->editNote($r, $c, $p)));

        $router->post('/cases/{id}/evidence', $wrap(static fn (Request $r, AuthContext $c, array $p) => $evidenceController->upload($r, $c, $p)));
        $router->get('/cases/{id}/evidence/manifest', $wrap(static fn (Request $r, AuthContext $c, array $p) => $evidenceController->manifest($r, $c, $p)));
        $router->get('/evidence/{uid}', $wrap(static fn (Request $r, AuthContext $c, array $p) => $evidenceController->preview($r, $c, $p)));
        $router->post('/evidence/{uid}/verify', $wrap(static fn (Request $r, AuthContext $c, array $p) => $evidenceController->verify($r, $c, $p)));
        $router->get('/evidence/{uid}/download', $wrap(static fn (Request $r, AuthContext $c, array $p) => $evidenceController->download($r, $c, $p)));
        $router->post('/evidence/{uid}/hold', $wrap(static fn (Request $r, AuthContext $c, array $p) => $evidenceController->toggleHold($r, $c, $p)));

        // Release 2 Workbenches: IOCVault, EnvelopeX, LogSleuth, Correlations
        $router->get('/iocs', $wrap(static fn (Request $r, AuthContext $c) => $iocController->index($r, $c)));
        $router->post('/iocs', $wrap(static fn (Request $r, AuthContext $c) => $iocController->store($r, $c)));
        $router->get('/iocs/import', $wrap(static fn (Request $r, AuthContext $c) => $iocController->showImport($r, $c)));
        $router->post('/iocs/import', $wrap(static fn (Request $r, AuthContext $c) => $iocController->handleImport($r, $c)));
        $router->get('/iocs/export', $wrap(static fn (Request $r, AuthContext $c) => $iocController->export($r, $c)));
        $router->get('/iocs/watchlists', $wrap(static fn (Request $r, AuthContext $c) => $iocController->watchlists($r, $c)));
        $router->post('/iocs/watchlists', $wrap(static fn (Request $r, AuthContext $c) => $iocController->addWatchlist($r, $c)));
        $router->post('/iocs/allowlists', $wrap(static fn (Request $r, AuthContext $c) => $iocController->addAllowlist($r, $c)));
        $router->get('/iocs/cve', $wrap(static fn (Request $r, AuthContext $c) => $iocController->cveIndex($r, $c)));
        $router->post('/iocs/cve', $wrap(static fn (Request $r, AuthContext $c) => $iocController->cveLookup($r, $c)));
        $router->get('/iocs/{uid}', $wrap(static fn (Request $r, AuthContext $c, array $p) => $iocController->show($r, $c, $p)));
        $router->post('/iocs/{uid}/assess', $wrap(static fn (Request $r, AuthContext $c, array $p) => $iocController->assess($r, $c, $p)));

        $router->get('/envelopex', $wrap(static fn (Request $r, AuthContext $c) => $envelopeXController->index($r, $c)));
        $router->post('/envelopex/analyze', $wrap(static fn (Request $r, AuthContext $c) => $envelopeXController->analyze($r, $c)));
        $router->get('/envelopex/enterprise', $wrap(static fn (Request $r, AuthContext $c) => $envelopeXController->enterpriseIndex($r, $c)));
        $router->post('/envelopex/enterprise/relays', $wrap(static fn (Request $r, AuthContext $c) => $envelopeXController->addTrustedRelay($r, $c)));
        $router->post('/envelopex/enterprise/taxonomy', $wrap(static fn (Request $r, AuthContext $c) => $envelopeXController->addTaxonomy($r, $c)));
        $router->post('/envelopex/enterprise/connectors', $wrap(static fn (Request $r, AuthContext $c) => $envelopeXController->saveConnector($r, $c)));
        $router->post('/envelopex/enterprise/connectors/{uid}/sync', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->syncConnector($r, $c, $p)));
        $router->post('/envelopex/enterprise/connectors/{uid}/revoke', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->revokeConnector($r, $c, $p)));
        $router->post('/envelopex/enterprise/webhooks', $wrap(static fn (Request $r, AuthContext $c) => $envelopeXController->registerWebhook($r, $c)));
        $router->post('/envelopex/enterprise/reporter/{uid}/notify', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->updateReporterNotification($r, $c, $p)));
        $router->post('/envelopex/report-phishing', $wrap(static fn (Request $r, AuthContext $c) => $envelopeXController->reportPhishing($r, $c)));
        $router->get('/envelopex/reports/{reportUid}/export', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->exportReport($r, $c, $p)));
        $router->get('/envelopex/attachment/{attUid}/download', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->downloadAttachment($r, $c, $p)));
        $router->get('/envelopex/{uid}', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->show($r, $c, $p)));
        $router->get('/envelopex/{uid}/body-sandbox', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->bodySandbox($r, $c, $p)));
        $router->post('/envelopex/{uid}/reprocess', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->reprocess($r, $c, $p)));
        $router->post('/envelopex/{uid}/assign', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->assign($r, $c, $p)));
        $router->post('/envelopex/{uid}/flag', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->flagArtifact($r, $c, $p)));
        $router->post('/envelopex/{uid}/verdict', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->updateVerdict($r, $c, $p)));
        $router->post('/envelopex/{uid}/notes', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->addNote($r, $c, $p)));
        $router->post('/envelopex/{uid}/tags', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->updateTags($r, $c, $p)));
        $router->post('/envelopex/{uid}/link-case', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->linkCase($r, $c, $p)));
        $router->post('/envelopex/{uid}/enrich', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->enrich($r, $c, $p)));
        $router->post('/envelopex/{uid}/promote', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->promote($r, $c, $p)));
        $router->post('/envelopex/{uid}/report', $wrap(static fn (Request $r, AuthContext $c, array $p) => $envelopeXController->generateReport($r, $c, $p)));

        $router->get('/logsleuth', $wrap(static fn (Request $r, AuthContext $c) => $logSleuthController->index($r, $c)));
        $router->post('/logsleuth/analyze', $wrap(static fn (Request $r, AuthContext $c) => $logSleuthController->analyze($r, $c)));
        $router->get('/logsleuth/{uid}', $wrap(static fn (Request $r, AuthContext $c, array $p) => $logSleuthController->show($r, $c, $p)));
        $router->post('/logsleuth/{uid}/promote', $wrap(static fn (Request $r, AuthContext $c, array $p) => $logSleuthController->promote($r, $c, $p)));

        $router->get('/correlations', $wrap(static fn (Request $r, AuthContext $c) => $corrController->index($r, $c)));
        $router->post('/correlations/{uid}/disposition', $wrap(static fn (Request $r, AuthContext $c, array $p) => $corrController->updateDisposition($r, $c, $p)));

        // Release 3 Workbenches: URLScope, DNSScope, Providers & Enrichment, Reports
        $router->get('/urlscope', $wrap(static fn (Request $r, AuthContext $c) => $urlController->index($r, $c)));
        $router->post('/urlscope/analyze', $wrap(static fn (Request $r, AuthContext $c) => $urlController->analyze($r, $c)));
        $router->get('/urlscope/{uid}', $wrap(static fn (Request $r, AuthContext $c, array $p) => $urlController->show($r, $c, $p)));
        $router->post('/urlscope/{uid}/promote', $wrap(static fn (Request $r, AuthContext $c, array $p) => $urlController->promote($r, $c, $p)));

        $router->get('/dnsscope', $wrap(static fn (Request $r, AuthContext $c) => $dnsController->index($r, $c)));
        $router->post('/dnsscope/query', $wrap(static fn (Request $r, AuthContext $c) => $dnsController->query($r, $c)));
        $router->get('/dnsscope/{uid}', $wrap(static fn (Request $r, AuthContext $c, array $p) => $dnsController->show($r, $c, $p)));
        $router->post('/dnsscope/{uid}/promote', $wrap(static fn (Request $r, AuthContext $c, array $p) => $dnsController->promote($r, $c, $p)));

        $router->post('/enrichment/lookup', $wrap(static fn (Request $r, AuthContext $c) => $providerController->enrichIndicator($r, $c)));
        $router->get('/admin/providers', $wrap(static fn (Request $r, AuthContext $c) => $providerController->adminIndex($r, $c)));
        $router->post('/admin/providers/purge-deprecated-credentials', $wrap(static fn (Request $r, AuthContext $c) => $providerController->purgeDeprecated($r, $c)));
        $router->post('/admin/providers/{key}/configure', $wrap(static fn (Request $r, AuthContext $c, array $p) => $providerController->configure($r, $c, $p)));
        $router->post('/admin/providers/{key}/review-terms', $wrap(static fn (Request $r, AuthContext $c, array $p) => $providerController->approveTerms($r, $c, $p)));
        $router->post('/admin/providers/{key}/revoke', $wrap(static fn (Request $r, AuthContext $c, array $p) => $providerController->revoke($r, $c, $p)));
        $router->post('/admin/providers/{key}/test', $wrap(static fn (Request $r, AuthContext $c, array $p) => $providerController->test($r, $c, $p)));

        $router->get('/reports', $wrap(static fn (Request $r, AuthContext $c) => $reportController->index($r, $c)));
        $router->post('/reports/generate', $wrap(static fn (Request $r, AuthContext $c) => $reportController->generate($r, $c)));
        $router->get('/reports/{uid}', $wrap(static fn (Request $r, AuthContext $c, array $p) => $reportController->show($r, $c, $p)));
        $router->post('/reports/{uid}/approve', $wrap(static fn (Request $r, AuthContext $c, array $p) => $reportController->approve($r, $c, $p)));
        $router->get('/reports/{uid}/export', $wrap(static fn (Request $r, AuthContext $c, array $p) => $reportController->export($r, $c, $p)));

        // Administration: Organization, Users, Roles, Audit
        $router->get('/admin/organization', $wrap(static fn (Request $r, AuthContext $c) => $orgController->showProfile($r, $c)));
        $router->post('/admin/organization/profile', $wrap(static fn (Request $r, AuthContext $c) => $orgController->updateProfile($r, $c)));
        $router->post('/admin/organization/settings', $wrap(static fn (Request $r, AuthContext $c) => $orgController->updateSettings($r, $c)));
        $router->post('/admin/organization/logo', $wrap(static fn (Request $r, AuthContext $c) => $orgController->uploadLogo($r, $c)));
        $router->post('/admin/platform/organizations', $wrap(static fn (Request $r, AuthContext $c) => $orgController->createOrganizationPlatform($r, $c)));
        $router->post('/admin/platform/organizations/{id}/status', $wrap(static fn (Request $r, AuthContext $c, array $p) => $orgController->updateStatusPlatform($r, $c, $p)));

        $router->get('/admin/users', $wrap(static fn (Request $r, AuthContext $c) => $rbacController->usersIndex($r, $c)));
        $router->post('/admin/users/invite', $wrap(static fn (Request $r, AuthContext $c) => $rbacController->inviteUser($r, $c)));
        $router->post('/admin/users/{id}/roles', $wrap(static fn (Request $r, AuthContext $c, array $p) => $rbacController->updateUserRoles($r, $c, $p)));
        $router->post('/admin/users/{id}/disable', $wrap(static fn (Request $r, AuthContext $c, array $p) => $rbacController->disableUser($r, $c, $p)));
        $router->post('/admin/users/{id}/enable', $wrap(static fn (Request $r, AuthContext $c, array $p) => $rbacController->enableUser($r, $c, $p)));

        $router->get('/admin/roles', $wrap(static fn (Request $r, AuthContext $c) => $rbacController->rolesIndex($r, $c)));
        $router->post('/admin/roles', $wrap(static fn (Request $r, AuthContext $c) => $rbacController->createCustomRole($r, $c)));

        $router->get('/admin/audit', $wrap(static fn (Request $r, AuthContext $c) => $auditController->index($r, $c)));
        $router->get('/admin/audit/export', $wrap(static fn (Request $r, AuthContext $c) => $auditController->export($r, $c)));
        $router->get('/admin/audit/{uid}', $wrap(static fn (Request $r, AuthContext $c, array $p) => $auditController->detail($r, $c, $p)));
        $router->get('/admin/health', $wrap(static fn (Request $r, AuthContext $c) => $healthController->index($r, $c)));
        $router->get('/admin/rules', $wrap(static fn (Request $r, AuthContext $c) => $rulesController->index($r, $c)));
        $router->post('/admin/rules/suppressions', $wrap(static fn (Request $r, AuthContext $c) => $rulesController->createSuppression($r, $c)));
        $router->get('/admin/retention', $wrap(static fn (Request $r, AuthContext $c) => $retentionController->preview($r, $c)));

        $router->get('/findings', $wrap(static fn (Request $r, AuthContext $c) => $findingController->index($r, $c)));
        $router->get('/findings/{uid}', $wrap(static fn (Request $r, AuthContext $c, array $p) => $findingController->show($r, $c, $p)));
        $router->post('/findings/{uid}/disposition', $wrap(static fn (Request $r, AuthContext $c, array $p) => $findingController->updateDisposition($r, $c, $p)));
        $router->get('/relationships', $wrap(static fn (Request $r, AuthContext $c) => $relationshipController->index($r, $c)));
    }
}
