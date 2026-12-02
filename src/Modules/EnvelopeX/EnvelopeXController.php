<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Core\Config;
use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Auth\UserRepository;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Correlations\CorrelationRepository;
use ThreatSuite\Modules\Evidence\EvidenceRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class EnvelopeXController
{
    public function __construct(
        private readonly EmailIngestionService $ingestion,
        private readonly SubmissionRepository $submissions,
        private readonly EmailHistoryService $history,
        private readonly BodyAnalysisService $bodyAnalyzer,
        private readonly ClassificationService $classifier,
        private readonly ThreatEnrichmentService $threatIntel,
        private readonly ResolutionService $resolution,
        private readonly EmailReportService $reports,
        private readonly EmailConnectorService $connectors,
        private readonly WebhookService $webhooks,
        private readonly EnvelopeXService $legacyService,
        private readonly EnvelopeXRepository $legacyRepo,
        private readonly EvidenceRepository $evidenceRepo,
        private readonly CaseRepository $caseRepo,
        private readonly CaseService $caseService,
        private readonly CorrelationRepository $corrRepo,
        private readonly UserRepository $users,
        private readonly RbacService $rbac,
        private readonly AuditService $audit,
        private readonly Database $db,
        private readonly Config $config,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'envelopex');
        $orgId = (int) $ctx->organizationId;
        $selectedCaseId = (int) $request->query('case_id', 0);
        $page = max(1, (int) $request->query('page', 1));
        $limit = 20;
        $offset = ($page - 1) * $limit;

        $filters = [
            'q' => trim((string) $request->query('q', '')),
            'sender' => trim((string) $request->query('sender', '')),
            'domain' => trim((string) $request->query('domain', '')),
            'ip' => trim((string) $request->query('ip', '')),
            'hash' => trim((string) $request->query('hash', '')),
            'verdict' => trim((string) $request->query('verdict', '')),
            'severity' => trim((string) $request->query('severity', '')),
            'classification' => trim((string) $request->query('classification', '')),
            'source_type' => trim((string) $request->query('source_type', '')),
            'analyst_id' => trim((string) $request->query('analyst_id', '')),
            'date_from' => trim((string) $request->query('date_from', '')),
            'date_to' => trim((string) $request->query('date_to', '')),
        ];

        $searchRes = $this->history->search($orgId, $ctx, $filters, $limit, $offset);

        return Response::html($this->view->render('envelopex/index', [
            'pageTitle' => 'EnvelopeX — Phishing Email Investigation',
            'breadcrumbs' => [['label' => 'EnvelopeX', 'url' => '/envelopex']],
            'submissions' => $searchRes['items'],
            'total' => $searchRes['total'],
            'page' => $page,
            'limit' => $limit,
            'filters' => $filters,
            'cases' => $this->caseRepo->searchForOrg($orgId, $ctx, [], 50, 0)['items'],
            'existingArtifacts' => $this->evidenceRepo->listRecentEmailCandidatesForOrg($orgId, 25),
            'analysts' => $this->users->listActiveAnalystsForOrg($orgId),
            'taxonomy' => $this->classifier->listTaxonomyForOrg($orgId),
            'selectedCaseId' => $selectedCaseId,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function analyze(Request $request, AuthContext $ctx): Response
    {
        $caseId = (int) $request->post('case_id', 0);
        if ($caseId <= 0) {
            $this->sessions->flash('error', 'Select an authorized target case before ingesting email evidence.');
            return Response::redirect('/envelopex');
        }

        $files = $this->normalizeUploadedFiles($request);
        $rawHeaders = (string) $request->post('raw_headers', '');
        $rawMime = (string) $request->post('raw_mime', '');
        $existingArtifact = trim((string) $request->post('existing_artifact_uid', ''));
        $enableLiveDns = (string) $request->post('enable_live_dns', '1') === '1';

        try {
            $uids = $this->ingestion->ingestBatchOrSingle(
                $ctx,
                $caseId,
                $files,
                $rawHeaders,
                $rawMime,
                $existingArtifact !== '' ? $existingArtifact : null,
                '',
                $enableLiveDns,
                $request
            );
            if (count($uids) === 1) {
                $this->sessions->flash('success', 'Email quarantined and processed cleanly through the EnvelopeX forensic pipeline.');
                return Response::redirect('/envelopex/' . $uids[0]);
            }
            $this->sessions->flash('success', count($uids) . ' email submissions quarantined and analyzed cleanly.');
            return Response::redirect('/envelopex?case_id=' . $caseId);
        } catch (ValidationException|NotFoundException $e) {
            $this->sessions->flash('error', $e->getMessage());
            return Response::redirect('/envelopex?case_id=' . $caseId);
        }
    }

    /** @param array<string, string> $params */
    public function show(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $orgId = (int) $ctx->organizationId;
        $sub = $this->submissions->findByUidForOrg($uid, $orgId);

        if ($sub === null) {
            // Backward-compatibility check for Release 2 legacy envelopex_analyses rows
            $legacy = $this->legacyRepo->findByUidForOrg($uid, $orgId);
            if ($legacy === null) {
                throw new NotFoundException('EnvelopeX investigation not found.');
            }
            $this->caseService->getAuthorizedCase($ctx, (int) $legacy['case_id'], $request);
            return Response::html($this->view->render('envelopex/show_legacy', [
                'pageTitle' => 'EnvelopeX (Legacy) — ' . ($legacy['subject'] ?: $legacy['original_filename']),
                'breadcrumbs' => [
                    ['label' => 'EnvelopeX', 'url' => '/envelopex'],
                    ['label' => (string) $legacy['case_key'], 'url' => '/cases/' . (int) $legacy['case_id']],
                    ['label' => (string) $legacy['original_filename'], 'url' => '/envelopex/' . $uid],
                ],
                'analysis' => $legacy,
                'authSummary' => json_decode((string) $legacy['auth_summary_json'], true) ?: [],
                'headers' => json_decode((string) $legacy['headers_json'], true) ?: [],
                'receivedHops' => json_decode((string) $legacy['received_hops_json'], true) ?: [],
                'urls' => json_decode((string) $legacy['urls_json'], true) ?: [],
                'attachments' => json_decode((string) $legacy['attachments_json'], true) ?: [],
                'ips' => json_decode((string) $legacy['ips_json'], true) ?: [],
                'findings' => json_decode((string) $legacy['findings_json'], true) ?: [],
                'correlations' => $this->corrRepo->searchForOrg($orgId, ['case_id' => (int) $legacy['case_id'], 'source_module' => 'envelopex'], 50, 0)['items'],
                'success' => $this->sessions->flash('success'),
                'error' => $this->sessions->flash('error'),
            ]));
        }

        $caseId = (int) $sub['case_id'];
        $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        $bundle = $this->submissions->loadSubmissionBundle($orgId, (int) $sub['id']);
        $correlations = $this->corrRepo->searchForOrg($orgId, ['case_id' => $caseId, 'source_module' => 'envelopex'], 50, 0)['items'];
        $localIocMatches = $this->threatIntel->matchLocalIocVault($orgId, $bundle);
        $riskAssessment = $this->classifier->assessExplainableRisk($bundle['findings'], $bundle['enrichments']);
        $relatedSubmissions = $this->submissions->listRelatedSubmissions($orgId, (int) $sub['id'], (string) $sub['sha256_hash'], $sub['sender_domain'], $sub['message_id']);

        $activeTab = (string) $request->query('tab', 'overview');
        $allowedTabs = ['overview', 'headers', 'received', 'xheaders', 'security', 'body', 'urls', 'attachments', 'intel', 'resolution', 'history'];
        if (!in_array($activeTab, $allowedTabs, true)) {
            $activeTab = 'overview';
        }

        $plainBody = '';
        $htmlBody = '';
        foreach ($bundle['parts'] as $p) {
            if (!empty($p['is_body_text']) && !empty($p['decoded_text'])) {
                $plainBody .= ($plainBody !== '' ? "\n\n" : '') . $p['decoded_text'];
            }
            if (!empty($p['is_body_html']) && !empty($p['decoded_text'])) {
                $htmlBody .= ($htmlBody !== '' ? "\n" : '') . $p['decoded_text'];
            }
        }
        $bodyAnalysis = $this->bodyAnalyzer->analyze($plainBody, $htmlBody);

        // Load raw email excerpt safely (capped at 128 KB) for side-by-side raw source viewer
        $rawSourcePreview = '';
        $quarantineRoot = realpath($this->config->resolvePath((string) $this->config->get('app.storage.quarantine', 'storage/quarantine')));
        if ($quarantineRoot !== false && !empty($sub['storage_key'])) {
            $path = $quarantineRoot . '/' . ltrim((string) $sub['storage_key'], '/');
            if (is_file($path) && is_readable($path)) {
                $rawSourcePreview = (string) file_get_contents($path, false, null, 0, 131072);
            }
        }

        return Response::html($this->view->render('envelopex/show', [
            'pageTitle' => 'EnvelopeX — ' . ($sub['subject'] ?: $sub['original_filename']),
            'breadcrumbs' => [
                ['label' => 'EnvelopeX', 'url' => '/envelopex'],
                ['label' => (string) $sub['case_key'], 'url' => '/cases/' . $caseId],
                ['label' => (string) $sub['original_filename'], 'url' => '/envelopex/' . $uid],
            ],
            'sub' => $sub,
            'bundle' => $bundle,
            'activeTab' => $activeTab,
            'bodyAnalysis' => $bodyAnalysis,
            'rawSourcePreview' => $rawSourcePreview,
            'correlations' => $correlations,
            'localIocMatches' => $localIocMatches,
            'enabledProviders' => $this->threatIntel->listEnabledProvidersForOrg($orgId),
            'riskAssessment' => $riskAssessment,
            'relatedSubmissions' => $relatedSubmissions,
            'analysts' => $this->users->listActiveAnalystsForOrg($orgId),
            'cases' => $this->caseRepo->searchForOrg($orgId, $ctx, [], 50, 0)['items'],
            'taxonomy' => $this->classifier->listTaxonomyForOrg($orgId),
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    /**
     * Serve untrusted email HTML inside an isolated sandboxed response with zero scripts, zero same-origin privileges,
     * and blocked external images.
     *
     * @param array<string, string> $params
     */
    public function bodySandbox(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $orgId = (int) $ctx->organizationId;
        $sub = $this->submissions->findByUidForOrg($uid, $orgId);
        if ($sub === null) {
            throw new NotFoundException('EnvelopeX submission not found.');
        }
        $this->caseService->getAuthorizedCase($ctx, (int) $sub['case_id'], $request);
        $this->rbac->requirePermission($ctx, 'artifacts.view', $request, 'email_submission', $uid, (int) $sub['case_id']);

        $bundle = $this->submissions->loadSubmissionBundle($orgId, (int) $sub['id']);
        $html = '';
        foreach ($bundle['parts'] as $p) {
            if (!empty($p['is_body_html']) && !empty($p['decoded_text'])) {
                $html .= $p['decoded_text'];
            }
        }
        $analyzed = $this->bodyAnalyzer->analyze(null, $html);
        $doc = $this->bodyAnalyzer->wrapSandboxedHtmlDocument($analyzed['sanitized_html_fragment']);

        return Response::html($doc)
            ->withHeader('X-Frame-Options', 'SAMEORIGIN')
            ->withHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'")
            ->withHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    }

    /** @param array<string, string> $params */
    public function reprocess(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        try {
            $this->ingestion->reprocessSubmission($ctx, $uid, true, $request);
            $this->sessions->flash('success', 'Submission reprocessed cleanly.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/' . $uid);
    }

    /** @param array<string, string> $params */
    public function assign(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $raw = trim((string) $request->post('analyst_id', ''));
        try {
            $this->resolution->assignAnalyst($ctx, $uid, $raw !== '' ? (int) $raw : null, $request);
            $this->sessions->flash('success', 'Analyst assignment updated.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/' . $uid . '?tab=resolution');
    }

    /** @param array<string, string> $params */
    public function flagArtifact(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        try {
            $this->resolution->flagArtifact(
                $ctx,
                $uid,
                (string) $request->post('indicator_type', 'domain'),
                (string) $request->post('indicator_value', ''),
                (string) $request->post('reason', ''),
                (string) $request->post('evidence_ref', ''),
                (string) $request->post('severity', 'medium'),
                (int) $request->post('confidence', 75),
                (string) $request->post('sync_iocvault', '0') === '1',
                $request
            );
            $this->sessions->flash('success', 'Artifact indicator flagged with analytical rationale.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/' . $uid . '?tab=resolution');
    }

    /** @param array<string, string> $params */
    public function updateVerdict(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        try {
            $this->resolution->resolveOrUpdateVerdict(
                $ctx,
                $uid,
                (string) $request->post('verdict', 'unknown'),
                (string) $request->post('classification_code', ''),
                (string) $request->post('severity', 'medium'),
                (string) $request->post('resolution_status', 'in_review'),
                (string) $request->post('rationale', ''),
                $request
            );
            $this->sessions->flash('success', 'Investigation verdict and resolution history updated.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/' . $uid . '?tab=resolution');
    }

    /** @param array<string, string> $params */
    public function addNote(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        try {
            $this->resolution->addNote($ctx, $uid, (string) $request->post('visibility', 'internal'), (string) $request->post('body', ''), $request);
            $this->sessions->flash('success', 'Analyst note added.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/' . $uid . '?tab=resolution');
    }

    /** @param array<string, string> $params */
    public function updateTags(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        try {
            $this->resolution->updateTags($ctx, $uid, (string) $request->post('tags', ''), $request);
            $this->sessions->flash('success', 'Tags updated.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/' . $uid . '?tab=resolution');
    }

    /** @param array<string, string> $params */
    public function linkCase(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $targetCaseId = (int) $request->post('case_id', 0);
        try {
            $this->resolution->linkCase($ctx, $uid, $targetCaseId, $request);
            $this->sessions->flash('success', 'Submission linked to selected case.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/' . $uid . '?tab=resolution');
    }

    /** @param array<string, string> $params */
    public function enrich(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        try {
            $this->threatIntel->enrichSubmissionIndicator(
                $ctx,
                $uid,
                (string) $request->post('provider_key', ''),
                (string) $request->post('indicator_type', ''),
                (string) $request->post('indicator_value', ''),
                (string) $request->post('source_location', 'envelopex'),
                (string) $request->post('confirm_external', '0') === '1',
                $request
            );
            $this->sessions->flash('success', 'External threat intelligence lookup recorded.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/' . $uid . '?tab=intel');
    }

    /** @param array<string, string> $params */
    public function promote(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $orgId = (int) $ctx->organizationId;
        $rawItems = $request->post('indicators', []);
        $selected = [];
        if (is_array($rawItems)) {
            foreach ($rawItems as $encoded) {
                $decoded = json_decode((string) $encoded, true);
                if (is_array($decoded) && !empty($decoded['type']) && !empty($decoded['value'])) {
                    $selected[] = [
                        'type' => (string) $decoded['type'],
                        'value' => (string) $decoded['value'],
                        'context' => (string) ($decoded['context'] ?? 'EnvelopeX'),
                    ];
                }
            }
        }

        // Handle new submissions via ResolutionService/IocVault, or fallback to legacy
        $sub = $this->submissions->findByUidForOrg($uid, $orgId);
        if ($sub !== null) {
            $this->rbac->requirePermission($ctx, 'iocs.create', $request, 'email_submission', $uid, (int) $sub['case_id']);
            $this->caseService->getAuthorizedCase($ctx, (int) $sub['case_id'], $request);
            try {
                $count = 0;
                foreach ($selected as $item) {
                    $this->resolution->flagArtifact($ctx, $uid, $item['type'], $item['value'], 'Promoted from EnvelopeX indicators (' . $item['context'] . ')', $item['context'], 'medium', 70, true, $request);
                    $count++;
                }
                $this->sessions->flash('success', "Recorded {$count} indicator(s) in IOCVault and flagged artefacts.");
            } catch (ValidationException $e) {
                $this->sessions->flash('error', $e->getMessage());
            }
            return Response::redirect('/envelopex/' . $uid . '?tab=intel');
        }

        try {
            $added = $this->legacyService->promoteIndicatorsToIocVault($ctx, $uid, $selected, $request);
            $this->sessions->flash('success', "Recorded {$added} indicator sighting(s) in IOCVault and updated correlations.");
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/' . $uid);
    }

    /** @param array<string, string> $params */
    public function generateReport(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        try {
            $reportUid = $this->reports->generateReport($ctx, $uid, $request);
            $this->sessions->flash('success', "Immutable EnvelopeX forensic report snapshot ({$reportUid}) generated.");
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/' . $uid . '?tab=history');
    }

    /** @param array<string, string> $params */
    public function exportReport(Request $request, AuthContext $ctx, array $params): Response
    {
        $reportUid = (string) ($params['reportUid'] ?? '');
        $format = strtolower((string) $request->query('format', 'html'));
        $orgId = (int) $ctx->organizationId;
        $row = $this->reports->findReportByUid($reportUid, $orgId);
        if ($row === null) {
            throw new NotFoundException('EnvelopeX report snapshot not found.');
        }
        $this->caseService->getAuthorizedCase($ctx, (int) $row['case_id'], $request);
        $this->rbac->requirePermission($ctx, 'reports.export', $request, 'email_report_snapshot', $reportUid, (int) $row['case_id']);

        $this->audit->record($orgId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.report_export', 'success', $request, 'email_report_snapshot', $reportUid, (int) $row['case_id'], null, ['format' => $format]);

        if ($format === 'pdf') {
            return Response::textDownload(
                $this->reports->buildPdfBytes($row),
                "envelopex-report-{$reportUid}.pdf",
                'application/pdf'
            );
        }
        return Response::textDownload(
            (string) $row['rendered_html'],
            "envelopex-report-{$reportUid}.html",
            'text/html; charset=UTF-8'
        );
    }

    /** @param array<string, string> $params */
    public function downloadAttachment(Request $request, AuthContext $ctx, array $params): Response
    {
        $attUid = (string) ($params['attUid'] ?? '');
        $orgId = (int) $ctx->organizationId;
        $att = $this->submissions->findAttachmentByUidForOrg($attUid, $orgId);
        if ($att === null) {
            throw new NotFoundException('Quarantined attachment not found.');
        }
        $this->caseService->getAuthorizedCase($ctx, (int) $att['case_id'], $request);
        $this->rbac->requirePermission($ctx, 'artifacts.download', $request, 'email_attachment', $attUid, (int) $att['case_id']);

        $quarantineRoot = realpath($this->config->resolvePath((string) $this->config->get('app.storage.quarantine', 'storage/quarantine')));
        if ($quarantineRoot === false || empty($att['quarantine_storage_key'])) {
            throw new NotFoundException('Quarantined attachment file missing.');
        }
        $path = $quarantineRoot . '/' . ltrim((string) $att['quarantine_storage_key'], '/');
        if (!is_file($path) || !is_readable($path)) {
            throw new NotFoundException('Quarantined attachment file unreadable.');
        }

        $this->audit->record($orgId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.attachment_download', 'success', $request, 'email_attachment', $attUid, (int) $att['case_id'], null, ['sha256' => $att['sha256_hash']]);

        // Always force application/octet-stream attachment download to prevent browser execution
        return Response::download($path, (string) $att['filename'], 'application/octet-stream');
    }

    public function enterpriseIndex(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.read', $request, 'envelopex_enterprise');
        $orgId = (int) $ctx->organizationId;

        return Response::html($this->view->render('envelopex/enterprise', [
            'pageTitle' => 'EnvelopeX — Enterprise & Trust Settings',
            'breadcrumbs' => [
                ['label' => 'EnvelopeX', 'url' => '/envelopex'],
                ['label' => 'Enterprise & Settings', 'url' => '/envelopex/enterprise'],
            ],
            'relays' => $this->submissions->listTrustedRelays($orgId),
            'taxonomy' => $this->classifier->listTaxonomyForOrg($orgId),
            'connectors' => $this->connectors->listConnectors($orgId),
            'connectorTypes' => EmailConnectorService::SUPPORTED_TYPES,
            'webhooks' => $this->webhooks->listWebhooks($orgId),
            'deliveries' => $this->webhooks->listDeliveries($orgId, 20),
            'reporterSubmissions' => $this->connectors->listReporterSubmissions($orgId, 25),
            'reporterStatuses' => EmailConnectorService::REPORTER_STATUSES,
            'cases' => $this->caseRepo->searchForOrg($orgId, $ctx, [], 50, 0)['items'],
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function addTrustedRelay(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'settings.manage', $request, 'email_trusted_relay');
        $orgId = (int) $ctx->organizationId;
        $label = trim((string) $request->post('label', ''));
        $matchType = (string) $request->post('match_type', 'ip_cidr');
        $pattern = trim((string) $request->post('match_pattern', ''));
        $notes = trim((string) $request->post('notes', ''));

        if ($label === '' || $pattern === '' || !in_array($matchType, ['ip_cidr', 'hostname_suffix'], true)) {
            $this->sessions->flash('error', 'Valid relay label, match type, and pattern are required.');
            return Response::redirect('/envelopex/enterprise');
        }

        $this->db->execute(
            'INSERT INTO email_trusted_relays (organization_id, label, match_type, match_pattern, notes, created_by, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE label = VALUES(label), notes = VALUES(notes)',
            [$orgId, mb_substr($label, 0, 120), $matchType, mb_substr(strtolower($pattern), 0, 255), $notes !== '' ? mb_substr($notes, 0, 255) : null, $ctx->userId, gmdate('Y-m-d H:i:s')]
        );
        $this->audit->record($orgId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.trusted_relay_add', 'success', $request, 'email_trusted_relay', $pattern);
        $this->sessions->flash('success', 'Trusted mail relay infrastructure rule saved.');
        return Response::redirect('/envelopex/enterprise');
    }

    public function addTaxonomy(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'settings.manage', $request, 'email_classification_taxonomy');
        try {
            $this->classifier->addCustomTaxonomy(
                (int) $ctx->organizationId,
                (string) $request->post('code', ''),
                (string) $request->post('label', ''),
                (string) $request->post('description', '')
            );
            $this->sessions->flash('success', 'Classification taxonomy code saved.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/enterprise');
    }

    public function saveConnector(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'enrichment.configure', $request, 'email_connector_config');
        $orgId = (int) $ctx->organizationId;
        try {
            $uid = $this->connectors->saveConnectorConfig(
                $orgId,
                $ctx->userId,
                (string) $request->post('connector_type', ''),
                (string) $request->post('display_name', ''),
                trim((string) $request->post('tenant_identifier', '')) ?: null,
                trim((string) $request->post('target_mailbox', '')) ?: null,
                ['sso_entity_id' => trim((string) $request->post('sso_entity_id', ''))],
                (string) $request->post('secret_token', ''),
                (string) $request->post('enabled', '0') === '1'
            );
            $this->audit->record($orgId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.connector_save', 'success', $request, 'email_connector_config', $uid);
            $this->sessions->flash('success', 'Enterprise connector configuration stored securely.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/enterprise');
    }

    /** @param array<string, string> $params */
    public function syncConnector(Request $request, AuthContext $ctx, array $params): Response
    {
        $this->rbac->requirePermission($ctx, 'enrichment.configure', $request, 'email_connector_config');
        $uid = (string) ($params['uid'] ?? '');
        $orgId = (int) $ctx->organizationId;
        $caseId = (int) $request->post('case_id', 0);

        $syncRes = $this->connectors->syncMailboxConnector($orgId, $uid);
        if (!$syncRes['ok']) {
            $this->sessions->flash('error', 'Connector sync reported: ' . $syncRes['message']);
            return Response::redirect('/envelopex/enterprise');
        }
        if ($caseId <= 0) {
            $this->sessions->flash('error', 'Select a target case to store pulled connector messages.');
            return Response::redirect('/envelopex/enterprise');
        }

        $count = 0;
        foreach ($syncRes['fetched'] as $m) {
            $this->ingestion->ingestRawString($ctx, $caseId, $m['raw_eml'], 'connector-' . $m['external_id'] . '.eml', 'connector_m365', true, $request);
            $count++;
        }
        $this->sessions->flash('success', "Pulled and quarantined {$count} message(s) from connector.");
        return Response::redirect('/envelopex/enterprise');
    }

    /** @param array<string, string> $params */
    public function revokeConnector(Request $request, AuthContext $ctx, array $params): Response
    {
        $this->rbac->requirePermission($ctx, 'enrichment.configure', $request, 'email_connector_config');
        $uid = (string) ($params['uid'] ?? '');
        $this->connectors->revokeConnector((int) $ctx->organizationId, $ctx->userId, $uid);
        $this->audit->record((int) $ctx->organizationId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.connector_revoke', 'success', $request, 'email_connector_config', $uid);
        $this->sessions->flash('success', 'Connector credentials revoked and disabled.');
        return Response::redirect('/envelopex/enterprise');
    }

    public function registerWebhook(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'settings.manage', $request, 'email_webhook');
        $events = $request->post('event_types', []);
        if (!is_array($events) || $events === []) {
            $events = ['submission.analyzed', 'verdict.malicious'];
        }
        try {
            $uid = $this->webhooks->registerWebhook(
                (int) $ctx->organizationId,
                $ctx->userId,
                (string) $request->post('name', ''),
                (string) $request->post('target_url', ''),
                array_map('strval', $events),
                (string) $request->post('signing_secret', '')
            );
            $this->audit->record((int) $ctx->organizationId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.webhook_add', 'success', $request, 'email_webhook', $uid);
            $this->sessions->flash('success', 'Signed webhook endpoint registered.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/enterprise');
    }

    public function reportPhishing(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'analysis.run', $request, 'email_reporter_submission');
        $orgId = (int) $ctx->organizationId;
        $reporterEmail = trim((string) $request->post('reporter_email', $ctx->email));
        $reporterName = trim((string) $request->post('reporter_name', $ctx->fullName));
        $notes = trim((string) $request->post('reporter_notes', ''));
        $caseId = (int) $request->post('case_id', 0);

        $files = $this->normalizeUploadedFiles($request);
        $rawSource = (string) $request->post('raw_mime', '');

        try {
            if ($caseId <= 0) {
                $caseId = $this->caseService->createCase($ctx, [
                    'title' => 'User-Reported Phishing: ' . mb_substr($reporterEmail, 0, 80),
                    'summary' => 'Auto-created investigation case from Employee Phishing Reporting portal.',
                    'category' => 'phishing',
                    'severity' => 'medium',
                    'access_policy' => 'organization',
                    'lead_analyst_id' => $ctx->userId,
                ], $request);
            }

            $uids = $this->ingestion->ingestBatchOrSingle($ctx, $caseId, $files, '', $rawSource, null, 'reporter_portal', true, $request);
            $subRow = $this->submissions->findByUidForOrg($uids[0], $orgId);
            $this->connectors->recordReporterSubmission($orgId, $subRow !== null ? (int) $subRow['id'] : null, $caseId, $reporterEmail, $reporterName, $notes);

            $this->sessions->flash('success', 'Employee phishing report quarantined and queued under Investigation ' . ($subRow['case_key'] ?? '') . '.');
            return Response::redirect('/envelopex/' . $uids[0]);
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
            return Response::redirect('/envelopex/enterprise');
        }
    }

    /** @param array<string, string> $params */
    public function updateReporterNotification(Request $request, AuthContext $ctx, array $params): Response
    {
        $this->rbac->requirePermission($ctx, 'cases.update', $request, 'email_reporter_submission');
        $uid = (string) ($params['uid'] ?? '');
        try {
            $this->connectors->updateReporterNotification((int) $ctx->organizationId, $uid, (string) $request->post('notification_status', 'received'));
            $this->sessions->flash('success', 'Reporter notification status updated safely (no internal forensics exposed).');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/envelopex/enterprise');
    }

    /** @return list<array<string, mixed>> */
    private function normalizeUploadedFiles(Request $request): array
    {
        $multi = $request->file('eml_files');
        $out = [];
        if (is_array($multi) && isset($multi['name']) && is_array($multi['name'])) {
            foreach ($multi['name'] as $i => $name) {
                if (($multi['error'][$i] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
                    continue;
                }
                $out[] = [
                    'name' => $name,
                    'type' => $multi['type'][$i] ?? '',
                    'tmp_name' => $multi['tmp_name'][$i] ?? '',
                    'error' => $multi['error'][$i] ?? UPLOAD_ERR_NO_FILE,
                    'size' => $multi['size'][$i] ?? 0,
                ];
            }
        }
        $single = $request->file('eml_file');
        if (is_array($single) && ($single['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $out[] = $single;
        }
        return $out;
    }
}
