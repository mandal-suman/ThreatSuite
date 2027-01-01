<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Reports;

use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Correlations\CorrelationRepository;
use ThreatSuite\Modules\DNSScope\DnsScopeRepository;
use ThreatSuite\Modules\EnvelopeX\EnvelopeXRepository;
use ThreatSuite\Modules\Evidence\EvidenceRepository;
use ThreatSuite\Modules\IOCVault\IocRepository;
use ThreatSuite\Modules\LogSleuth\LogSleuthRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;
use ThreatSuite\Modules\URLScope\UrlScopeRepository;

class ReportService
{
    public function __construct(
        private readonly ReportRepository $repo,
        private readonly CaseService $caseService,
        private readonly CaseRepository $caseRepo,
        private readonly EvidenceRepository $evidenceRepo,
        private readonly IocRepository $iocRepo,
        private readonly CorrelationRepository $corrRepo,
        private readonly EnvelopeXRepository $envelopeRepo,
        private readonly LogSleuthRepository $logRepo,
        private readonly UrlScopeRepository $urlRepo,
        private readonly DnsScopeRepository $dnsRepo,
        private readonly RbacService $rbac,
        private readonly AuditService $audit
    ) {
    }

    /** @param array<string, bool> $redactionProfile */
    public function generateSnapshot(
        AuthContext $ctx,
        int $caseId,
        array $redactionProfile,
        string $analystConclusion,
        Request $request
    ): string {
        $case = $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'reports.generate', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;

        $profile = [
            'redact_emails' => !empty($redactionProfile['redact_emails']),
            'redact_ips' => !empty($redactionProfile['redact_ips']),
            'redact_url_queries' => !empty($redactionProfile['redact_url_queries']),
            'exclude_internal_notes' => !empty($redactionProfile['exclude_internal_notes']),
        ];

        $artifacts = $this->evidenceRepo->listForCase($caseId, $orgId);
        $iocs = $this->iocRepo->listForCase($caseId, $orgId);
        $correlations = $this->corrRepo->listForCase($caseId, $orgId);
        $events = $this->caseRepo->listEvents($caseId, $orgId, 100);
        $notes = $this->caseRepo->listNotes($caseId, $orgId);

        $filteredNotes = [];
        foreach ($notes as $n) {
            if ($profile['exclude_internal_notes'] && $n['visibility'] === 'internal') {
                continue;
            }
            $filteredNotes[] = [
                'author' => $n['author_name'],
                'visibility' => $n['visibility'],
                'created_at_utc' => $n['created_at'],
                'body' => ReportRedactor::redactText((string) $n['body'], $profile),
            ];
        }

        // Gather workbench findings scoped to this case
        $exList = array_values(array_filter($this->envelopeRepo->listForOrg($orgId, 100), static fn (array $r): bool => (int) $r['case_id'] === $caseId));
        $lsList = array_values(array_filter($this->logRepo->listForOrg($orgId, 100), static fn (array $r): bool => (int) $r['case_id'] === $caseId));
        $urlList = $this->urlRepo->listForCase($caseId, $orgId);
        $dnsList = $this->dnsRepo->listForCase($caseId, $orgId);

        $version = $this->repo->nextVersionForCase($caseId, $orgId);
        $now = gmdate('Y-m-d H:i:s');
        $reportUid = AuditService::uuidV4();
        $title = sprintf('%s Investigation Report (v%d)', $case['case_key'], $version);

        $snapshot = [
            'schema_version' => '2.0',
            'report_uid' => $reportUid,
            'version' => $version,
            'generated_at_utc' => $now,
            'generated_by' => $ctx->fullName,
            'organization_name' => $ctx->organizationName,
            'redaction_profile' => $profile,
            'source_attributions' => self::sourceAttributions(),
            'case' => [
                'case_key' => $case['case_key'],
                'title' => ReportRedactor::redactText((string) $case['title'], $profile),
                'severity' => $case['severity'],
                'status' => $case['status'],
                'category' => $case['category'],
                'lead_analyst' => $case['lead_analyst_name'] ?? 'Unassigned',
                'created_at_utc' => $case['created_at'],
                'updated_at_utc' => $case['updated_at'],
                'summary' => ReportRedactor::redactText((string) $case['summary'], $profile),
                'closure_summary' => $case['closure_summary'] !== null ? ReportRedactor::redactText((string) $case['closure_summary'], $profile) : null,
            ],
            'artifacts' => array_map(static fn (array $a): array => [
                'artifact_uid' => $a['artifact_uid'],
                'original_filename' => $a['original_filename'],
                'artifact_type' => $a['artifact_type'],
                'file_size' => (int) $a['file_size'],
                'sha256_hash' => $a['sha256_hash'],
                'integrity_status' => $a['integrity_status'],
                'ingested_at_utc' => $a['ingested_at'],
                'uploader' => $a['uploader_name'],
            ], $artifacts),
            'iocs' => array_map(static fn (array $i): array => [
                'type' => $i['indicator_type'],
                'value' => ReportRedactor::redactText((string) $i['normalized_value'], $profile),
                'threat_level' => $i['threat_level'],
                'confidence' => (int) $i['confidence'],
                'tlp' => $i['tlp'],
                'disposition' => $i['disposition'],
                'source_module' => $i['source_module'],
                'context' => ReportRedactor::redactText((string) $i['field_context'], $profile),
            ], $iocs),
            'correlations' => array_map(static fn (array $c): array => [
                'indicator' => ReportRedactor::redactText((string) $c['normalized_value'], $profile),
                'match_source' => $c['match_source'],
                'disposition' => $c['disposition'],
                'context' => ReportRedactor::redactText((string) $c['context_summary'], $profile),
            ], $correlations),
            'workbench_counts' => [
                'envelopex' => count($exList),
                'logsleuth' => count($lsList),
                'urlscope' => count($urlList),
                'dnsscope' => count($dnsList),
            ],
            'urlscope_observations' => array_map(static fn (array $u): array => [
                'url' => ReportRedactor::redactText((string) $u['redacted_url'], $profile),
                'host' => $u['host'],
                'analyzed_at_utc' => $u['analyzed_at'],
                'signals' => json_decode((string) $u['lexical_signals_json'], true) ?: [],
            ], $urlList),
            'dnsscope_observations' => array_map(static fn (array $d): array => [
                'target' => $d['query_target'],
                'resolver' => $d['resolver_key'],
                'status' => $d['response_status'],
                'analyzed_at_utc' => $d['analyzed_at'],
                'heuristics' => json_decode((string) $d['heuristics_json'], true) ?: [],
            ], $dnsList),
            'notes' => $filteredNotes,
            'timeline' => array_map(static fn (array $e): array => [
                'occurred_at_utc' => $e['occurred_at'],
                'actor' => $e['actor_name'] ?? 'System',
                'event_type' => $e['event_type'],
                'summary' => ReportRedactor::redactText((string) $e['summary'], $profile),
            ], $events),
            'analyst_conclusion' => ReportRedactor::redactText(trim($analystConclusion), $profile),
        ];

        $snapshotJson = json_encode($snapshot, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $renderedHtml = $this->renderStandaloneHtml($snapshot);
        $sha256 = hash('sha256', $snapshotJson);

        $this->repo->saveSnapshot([
            'report_uid' => $reportUid,
            'organization_id' => $orgId,
            'case_id' => $caseId,
            'version_number' => $version,
            'schema_version' => '2.0',
            'title' => $title,
            'redaction_profile' => $profile,
            'snapshot_json' => $snapshotJson,
            'rendered_html' => $renderedHtml,
            'sha256_hash' => $sha256,
            'analyst_conclusion' => $snapshot['analyst_conclusion'] !== '' ? $snapshot['analyst_conclusion'] : null,
            'case_updated_at_snapshot' => $case['updated_at'],
            'generated_by' => $ctx->userId,
            'generated_at' => $now,
        ]);

        $this->caseRepo->recordEvent($caseId, $orgId, $ctx->userId, 'report.generated', "Generated Case Report Snapshot v{$version}", [
            'report_uid' => $reportUid,
            'sha256' => $sha256,
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'reporting',
            'report.generate',
            'success',
            $request,
            'report_snapshot',
            $reportUid,
            $caseId,
            null,
            ['version' => $version, 'redaction_profile' => $profile, 'sha256' => $sha256],
            null,
            $ctx->sessionRef
        );

        return $reportUid;
    }

    /** @return array<string, mixed> */
    public function getAuthorizedSnapshot(AuthContext $ctx, string $reportUid, string $permission, Request $request): array
    {
        $orgId = (int) $ctx->organizationId;
        $report = $this->repo->findByUidForOrg($reportUid, $orgId);
        if ($report === null) {
            throw new NotFoundException('Report snapshot not found.');
        }
        $this->caseService->getAuthorizedCase($ctx, (int) $report['case_id'], $request);
        $this->rbac->requirePermission($ctx, $permission, $request, 'report_snapshot', $reportUid, (int) $report['case_id']);
        return $report;
    }

    public function buildPdfExport(AuthContext $ctx, string $reportUid, Request $request): string
    {
        $report = $this->getAuthorizedSnapshot($ctx, $reportUid, 'reports.export', $request);
        $snapshot = json_decode((string) $report['snapshot_json'], true) ?: [];

        $pdf = new SimplePdfWriter();
        $pdf->addHeading('ThreatSuite Case Investigation Report', 16);
        $pdf->addKeyValue('Report Title', (string) $report['title']);
        $pdf->addKeyValue('Organization', (string) ($snapshot['organization_name'] ?? $ctx->organizationName));
        $pdf->addKeyValue('Snapshot Version / UID', 'v' . $report['version_number'] . ' / ' . $report['report_uid']);
        $pdf->addKeyValue('Generated At (UTC)', (string) $report['generated_at']);
        $pdf->addKeyValue('Generated By', (string) ($report['generated_by_name'] ?? 'Analyst'));
        $pdf->addKeyValue('Snapshot SHA-256', (string) $report['sha256_hash']);

        $c = $snapshot['case'] ?? [];
        $pdf->addSectionTitle('1. Case Metadata & Executive Summary');
        $pdf->addKeyValue('Case Key', (string) ($c['case_key'] ?? ''));
        $pdf->addKeyValue('Title', (string) ($c['title'] ?? ''));
        $pdf->addKeyValue('Severity / Status', strtoupper((string) ($c['severity'] ?? '')) . ' / ' . strtoupper((string) ($c['status'] ?? '')));
        $pdf->addKeyValue('Lead Analyst', (string) ($c['lead_analyst'] ?? ''));
        $pdf->addParagraph((string) ($c['summary'] ?? ''));

        $pdf->addSectionTitle('2. Evidence Vault Manifest (' . count($snapshot['artifacts'] ?? []) . ' artifacts)');
        foreach ($snapshot['artifacts'] ?? [] as $a) {
            $pdf->addParagraph(sprintf('- %s | %s bytes | %s | SHA-256: %s', $a['original_filename'], $a['file_size'], $a['integrity_status'], $a['sha256_hash']), true, 8);
        }

        $pdf->addSectionTitle('3. Observed Indicators & Dispositions (' . count($snapshot['iocs'] ?? []) . ')');
        foreach ($snapshot['iocs'] ?? [] as $i) {
            $pdf->addParagraph(sprintf('- [%s] %s (%s, conf %d%%, %s, %s)', strtoupper((string) $i['type']), $i['value'], $i['threat_level'], $i['confidence'], $i['tlp'], $i['disposition']), true, 8);
        }

        $pdf->addSectionTitle('4. Cross-Module Correlations (' . count($snapshot['correlations'] ?? []) . ')');
        foreach ($snapshot['correlations'] ?? [] as $co) {
            $pdf->addParagraph(sprintf('- %s [%s / %s]: %s', $co['indicator'], $co['match_source'], $co['disposition'], $co['context']), false, 8);
        }

        if (!empty($snapshot['analyst_conclusion'])) {
            $pdf->addSectionTitle('5. Analyst Conclusion');
            $pdf->addParagraph((string) $snapshot['analyst_conclusion']);
        }

        $pdf->addSectionTitle('6. Evidentiary Caveats & Source Attributions');
        $pdf->addParagraph('Heuristic signals and external provider observations recorded in this snapshot represent supporting intelligence only and do not constitute an automated compromise verdict without analyst verification.');
        foreach (self::sourceAttributions() as $attr) {
            $pdf->addParagraph('- ' . $attr, false, 8);
        }

        $this->auditExport($ctx, $report, 'pdf', $request);
        return $pdf->output();
    }

    /** Record SOC Lead / Admin approval, rejection, or changes-requested decision on an immutable snapshot. */
    public function recordApprovalDecision(AuthContext $ctx, string $reportUid, string $decision, string $comment, Request $request): void
    {
        $report = $this->getAuthorizedSnapshot($ctx, $reportUid, 'reports.export', $request);
        if (!in_array($decision, ['approved', 'rejected', 'changes_requested'], true)) {
            throw new \ThreatSuite\Core\Exceptions\ValidationException('Invalid approval decision.');
        }
        $approvalUid = AuditService::uuidV4();
        $this->repo->recordApproval(
            (int) $ctx->organizationId,
            (int) $report['id'],
            $decision,
            trim($comment) !== '' ? trim($comment) : null,
            $ctx->userId,
            $approvalUid
        );
        $this->audit->record(
            (int) $ctx->organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'reporting',
            'report.approval_' . $decision,
            'success',
            $request,
            'report_snapshot',
            $reportUid,
            (int) $report['case_id'],
            null,
            ['decision' => $decision, 'approval_uid' => $approvalUid],
            null,
            $ctx->sessionRef
        );
    }

    /** Structured machine-readable case bundle export with evidence manifest (never includes raw evidence bytes). */
    public function buildCaseBundleJson(AuthContext $ctx, string $reportUid, Request $request): string
    {
        $report = $this->getAuthorizedSnapshot($ctx, $reportUid, 'reports.export', $request);
        $snapshot = json_decode((string) $report['snapshot_json'], true) ?: [];
        $bundle = [
            'bundle_schema' => 'threatsuite.case_bundle.v2',
            'exported_at_utc' => gmdate('Y-m-d\TH:i:s\Z'),
            'includes_raw_evidence_bytes' => false,
            'snapshot_uid' => (string) $report['report_uid'],
            'snapshot_sha256' => (string) $report['sha256_hash'],
            'approval_status' => (string) ($report['approval_status'] ?? 'draft'),
            'evidence_manifest' => [
                'generated_at_utc' => gmdate('Y-m-d\TH:i:s\Z'),
                'artifacts' => $snapshot['artifacts'] ?? [],
                'verification_note' => 'Hash-only manifest detects file alteration; verify exported files with EvidenceManifestVerifier.',
            ],
            'snapshot' => $snapshot,
            'source_attributions' => self::sourceAttributions(),
        ];
        $this->auditExport($ctx, $report, 'json_bundle', $request);
        return json_encode($bundle, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    /** @return list<string> */
    public static function sourceAttributions(): array
    {
        return [
            'This product uses data from the NVD API but is not endorsed or certified by the NVD.',
            'IP address data powered by IPinfo Lite (CC BY-SA 4.0) — network context only, not abuse reputation.',
            'Known-file data provided by CIRCL Hashlookup (CC-BY) — reference dataset match only, not a malware verdict.',
            'Exploit Prediction Scoring System (EPSS) data provided by FIRST.',
            'Historical results from retired community providers (AbuseIPDB Free, URLhaus, ThreatFox, MalwareBazaar) are marked Historical — provider retired.',
        ];
    }

    public function auditExport(AuthContext $ctx, array $report, string $format, Request $request): void
    {
        $this->audit->record(
            (int) $ctx->organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'reporting',
            'report.export',
            'success',
            $request,
            'report_snapshot',
            (string) $report['report_uid'],
            (int) $report['case_id'],
            null,
            [
                'version' => (int) $report['version_number'],
                'format' => $format,
                'redaction_profile' => json_decode((string) $report['redaction_profile_json'], true),
            ],
            null,
            $ctx->sessionRef
        );
    }

    /** @param array<string, mixed> $snapshot */
    private function renderStandaloneHtml(array $snapshot): string
    {
        $e = static fn (mixed $v): string => htmlspecialchars((string) ($v ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $c = $snapshot['case'] ?? [];

        $html = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><title>" . $e($c['case_key'] . ' Report v' . $snapshot['version']) . "</title>";
        $html .= "<style>body{font-family:system-ui,sans-serif;color:#111827;margin:32px;line-height:1.5;}h1,h2{border-bottom:1px solid #d1d5db;padding-bottom:4px;}table{width:100%;border-collapse:collapse;margin:12px 0;font-size:13px;}th,td{border:1px solid #d1d5db;padding:6px 8px;text-align:left;}th{background:#f3f4f6;}code{font-family:monospace;font-size:12px;word-break:break-all;}.meta{font-size:13px;color:#4b5563;}@media print{body{margin:12px;}}</style></head><body>";
        $html .= "<h1>ThreatSuite Investigation Report — " . $e($c['case_key']) . " (v" . (int) $snapshot['version'] . ")</h1>";
        $html .= "<p class=\"meta\">Organization: " . $e($snapshot['organization_name']) . " | Generated: " . $e($snapshot['generated_at_utc']) . " UTC | Author: " . $e($snapshot['generated_by']) . "</p>";

        $html .= "<h2>1. Case Overview &amp; Summary</h2>";
        $html .= "<p><strong>Title:</strong> " . $e($c['title']) . "<br><strong>Severity:</strong> " . $e($c['severity']) . " | <strong>Status:</strong> " . $e($c['status']) . " | <strong>Lead:</strong> " . $e($c['lead_analyst']) . "</p>";
        $html .= "<p>" . nl2br($e($c['summary'])) . "</p>";

        $html .= "<h2>2. Evidence Vault Manifest</h2><table><thead><tr><th>Filename</th><th>Type</th><th>Size</th><th>Integrity</th><th>SHA-256</th></tr></thead><tbody>";
        foreach ($snapshot['artifacts'] ?? [] as $a) {
            $html .= "<tr><td>" . $e($a['original_filename']) . "</td><td>" . $e($a['artifact_type']) . "</td><td>" . (int) $a['file_size'] . " B</td><td>" . $e($a['integrity_status']) . "</td><td><code>" . $e($a['sha256_hash']) . "</code></td></tr>";
        }
        $html .= "</tbody></table>";

        $html .= "<h2>3. Linked Indicators (IOCVault)</h2><table><thead><tr><th>Type</th><th>Value</th><th>Threat</th><th>TLP</th><th>Disposition</th></tr></thead><tbody>";
        foreach ($snapshot['iocs'] ?? [] as $i) {
            $html .= "<tr><td>" . $e($i['type']) . "</td><td><code>" . $e($i['value']) . "</code></td><td>" . $e($i['threat_level']) . "</td><td>" . $e($i['tlp']) . "</td><td>" . $e($i['disposition']) . "</td></tr>";
        }
        $html .= "</tbody></table>";

        $html .= "<h2>4. Cross-Module Correlations</h2><table><thead><tr><th>Indicator</th><th>Match Source</th><th>Disposition</th><th>Context</th></tr></thead><tbody>";
        foreach ($snapshot['correlations'] ?? [] as $co) {
            $html .= "<tr><td><code>" . $e($co['indicator']) . "</code></td><td>" . $e($co['match_source']) . "</td><td>" . $e($co['disposition']) . "</td><td>" . $e($co['context']) . "</td></tr>";
        }
        $html .= "</tbody></table>";

        if (!empty($snapshot['analyst_conclusion'])) {
            $html .= "<h2>5. Analyst Conclusion</h2><p>" . nl2br($e($snapshot['analyst_conclusion'])) . "</p>";
        }

        $html .= "<p class=\"meta\"><em>Notice: Heuristic indicators and external feed matches included in this report are supporting observations, not automated compromise verdicts.</em></p>";
        $html .= "<h2>6. Source Attributions &amp; Notices</h2><ul>";
        foreach (self::sourceAttributions() as $attr) {
            $html .= "<li>" . $e($attr) . "</li>";
        }
        $html .= "</ul></body></html>";
        return $html;
    }
}
