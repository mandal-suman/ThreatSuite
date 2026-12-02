<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Correlations\CorrelationRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;
use ThreatSuite\Modules\Reports\SimplePdfWriter;

class EmailReportService
{
    public function __construct(
        private readonly Database $db,
        private readonly SubmissionRepository $submissions,
        private readonly CorrelationRepository $corrRepo,
        private readonly CaseService $caseService,
        private readonly RbacService $rbac,
        private readonly AuditService $audit,
        private readonly ?WebhookService $webhooks = null
    ) {
    }

    /**
     * Generate an immutable, versioned EnvelopeX forensic report snapshot covering all 23 required sections.
     */
    public function generateReport(AuthContext $ctx, string $submissionUid, Request $request): string
    {
        $orgId = (int) $ctx->organizationId;
        $sub = $this->submissions->findByUidForOrg($submissionUid, $orgId);
        if ($sub === null) {
            throw new NotFoundException('EnvelopeX submission not found.');
        }
        $caseId = (int) $sub['case_id'];
        $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'reports.generate', $request, 'email_submission', $submissionUid, $caseId);

        $bundle = $this->submissions->loadSubmissionBundle($orgId, (int) $sub['id']);
        $correlations = $this->corrRepo->searchForOrg($orgId, ['case_id' => $caseId, 'source_module' => 'envelopex'], 100, 0)['items'];

        $verRow = $this->db->fetchOne(
            'SELECT COALESCE(MAX(version_number), 0) AS max_ver FROM email_report_snapshots WHERE organization_id = ? AND submission_id = ?',
            [$orgId, (int) $sub['id']]
        );
        $nextVersion = ((int) ($verRow['max_ver'] ?? 0)) + 1;
        $reportUid = AuditService::uuidV4();
        $now = gmdate('Y-m-d H:i:s');
        $title = sprintf('EnvelopeX Forensic Report — %s (v%d)', $sub['subject'] ?: $sub['original_filename'], $nextVersion);

        $snapshot = [
            'report_uid' => $reportUid,
            'version_number' => $nextVersion,
            'generated_at_utc' => $now,
            'generated_by' => $ctx->fullName,
            'organization' => ['name' => $ctx->organizationName, 'timezone' => $ctx->organizationTimezone],
            'investigation' => ['submission_uid' => $submissionUid, 'case_id' => $caseId, 'case_key' => $sub['case_key'], 'case_title' => $sub['case_title']],
            'email_metadata' => [
                'filename' => $sub['original_filename'],
                'source_type' => $sub['source_type'],
                'subject' => $sub['subject'],
                'message_id' => $sub['message_id'],
                'message_date_utc' => $sub['message_date_utc'],
                'parser_version' => $sub['parser_version'],
            ],
            'sender_recipient' => [
                'from_display_name' => $sub['from_display_name'],
                'from_address' => $sub['from_address'],
                'sender_domain' => $sub['sender_domain'],
                'return_path' => $sub['return_path'],
                'reply_to' => $sub['reply_to'],
                'to' => $sub['to_addresses'],
                'cc' => $sub['cc_addresses'],
            ],
            'headers' => $bundle['headers'],
            'received_hops' => $bundle['hops'],
            'x_headers' => array_values(array_filter($bundle['headers'], static fn (array $h): bool => !empty($h['is_x_header']))),
            'authentication' => $bundle['auth'],
            'body_parts' => array_map(static fn (array $p): array => [
                'part_index' => $p['part_index'],
                'mime_type' => $p['mime_type'],
                'size_bytes' => $p['size_bytes'],
                'sha256' => $p['content_sha256'],
                'preview' => mb_substr((string) ($p['decoded_text'] ?? ''), 0, 2000),
            ], $bundle['parts']),
            'urls' => $bundle['urls'],
            'attachments' => $bundle['attachments'],
            'enrichments' => $bundle['enrichments'],
            'flagged_artifacts' => $bundle['flagged'],
            'findings' => $bundle['findings'],
            'notes' => $bundle['notes'],
            'correlations' => $correlations,
            'resolution' => [
                'verdict' => $sub['verdict'],
                'classification_code' => $sub['classification_code'],
                'severity' => $sub['severity'],
                'risk_score' => $sub['risk_score'],
                'resolution_status' => $sub['resolution_status'],
                'resolved_by' => $sub['resolver_name'],
                'resolved_at' => $sub['resolved_at'],
                'verdict_history' => $bundle['verdicts'],
            ],
            'evidence_integrity' => [
                'artifact_uid' => $sub['artifact_uid'],
                'sha256_hash' => $sub['sha256_hash'],
                'file_size' => $sub['file_size'],
                'integrity_status' => $sub['integrity_status'],
            ],
            'timeline' => $bundle['events'],
        ];

        $snapshotJson = json_encode($snapshot, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $renderedHtml = $this->renderStandaloneHtml($title, $snapshot);
        $sha256 = hash('sha256', $snapshotJson);

        $this->db->execute(
            'INSERT INTO email_report_snapshots (
                report_uid, organization_id, submission_id, case_id, version_number,
                parser_version, title, snapshot_json, rendered_html, sha256_hash, generated_by, generated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $reportUid,
                $orgId,
                (int) $sub['id'],
                $caseId,
                $nextVersion,
                $sub['parser_version'],
                mb_substr($title, 0, 255),
                $snapshotJson,
                $renderedHtml,
                $sha256,
                $ctx->userId,
                $now,
            ]
        );

        $this->submissions->recordEvent($orgId, (int) $sub['id'], $ctx->userId, 'report.generated', "Generated EnvelopeX forensic report v{$nextVersion} ({$reportUid})");
        $this->audit->record($orgId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'envelopex', 'envelopex.report_generate', 'success', $request, 'email_report_snapshot', $reportUid, $caseId);

        if ($this->webhooks !== null) {
            $this->webhooks->dispatchEvent($orgId, 'report.generated', [
                'report_uid' => $reportUid,
                'submission_uid' => $submissionUid,
                'version' => $nextVersion,
                'sha256_hash' => $sha256,
            ]);
        }

        return $reportUid;
    }

    /** @return array<string, mixed>|null */
    public function findReportByUid(string $reportUid, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT r.*, u.full_name AS generated_by_name
             FROM email_report_snapshots r LEFT JOIN users u ON u.id = r.generated_by
             WHERE r.report_uid = ? AND r.organization_id = ? LIMIT 1',
            [$reportUid, $organizationId]
        );
    }

    public function buildPdfBytes(array $reportRow): string
    {
        $snap = json_decode((string) $reportRow['snapshot_json'], true) ?: [];
        $pdf = new SimplePdfWriter();

        $pdf->addHeading((string) $reportRow['title'], 14);
        $pdf->addParagraph(sprintf(
            'Report UID: %s | Version: v%d | Parser: v%s | Snapshot SHA-256: %s',
            (string) $reportRow['report_uid'],
            (int) $reportRow['version_number'],
            (string) $reportRow['parser_version'],
            (string) $reportRow['sha256_hash']
        ), true, 8);

        $pdf->addSectionTitle('1. Organization, Case & Evidence Integrity');
        $inv = $snap['investigation'] ?? [];
        $ev = $snap['evidence_integrity'] ?? [];
        $pdf->addParagraph(sprintf(
            "Organization: %s\nCase: %s — %s\nArtifact UID: %s | EML SHA-256: %s (%s)",
            (string) ($snap['organization']['name'] ?? ''),
            (string) ($inv['case_key'] ?? ''),
            (string) ($inv['case_title'] ?? ''),
            (string) ($ev['artifact_uid'] ?? ''),
            (string) ($ev['sha256_hash'] ?? ''),
            (string) ($ev['integrity_status'] ?? 'verified')
        ));

        $pdf->addSectionTitle('2. Verdict, Classification & Risk Resolution');
        $res = $snap['resolution'] ?? [];
        $pdf->addParagraph(sprintf(
            "Verdict: %s | Classification: %s | Severity: %s | Explainable Risk Score: %d/100 | Status: %s",
            strtoupper((string) ($res['verdict'] ?? 'unknown')),
            (string) ($res['classification_code'] ?? 'unclassified'),
            strtoupper((string) ($res['severity'] ?? 'medium')),
            (int) ($res['risk_score'] ?? 0),
            strtoupper((string) ($res['resolution_status'] ?? 'open'))
        ));

        $pdf->addSectionTitle('3. Sender, Recipient & Header Summary');
        $sr = $snap['sender_recipient'] ?? [];
        $em = $snap['email_metadata'] ?? [];
        $pdf->addParagraph(sprintf(
            "Subject: %s\nFrom: %s <%s>\nReturn-Path: %s\nReply-To: %s\nMessage-ID: %s",
            (string) ($em['subject'] ?? ''),
            (string) ($sr['from_display_name'] ?? ''),
            (string) ($sr['from_address'] ?? ''),
            (string) ($sr['return_path'] ?? ''),
            (string) ($sr['reply_to'] ?? ''),
            (string) ($em['message_id'] ?? '')
        ), true, 8);

        $pdf->addSectionTitle('4. Authentication Results (SPF / DKIM / DMARC / ARC)');
        foreach ($snap['authentication'] ?? [] as $a) {
            $pdf->addParagraph(sprintf(
                '%s (%s): %s [%s] — %s',
                strtoupper((string) $a['mechanism']),
                (string) ($a['evaluated_domain'] ?? '-'),
                strtoupper((string) $a['verdict']),
                (string) $a['evidence_source'],
                (string) $a['explanation']
            ), false, 8);
        }

        $pdf->addSectionTitle('5. SMTP Received Hops (' . count($snap['received_hops'] ?? []) . ')');
        foreach ($snap['received_hops'] ?? [] as $h) {
            $pdf->addParagraph(sprintf(
                'Hop #%d (Order %d): from=%s by=%s ip=%s time=%s trust=%s',
                (int) $h['hop_index'],
                (int) $h['chronological_order'],
                (string) ($h['from_host'] ?? '-'),
                (string) ($h['by_host'] ?? '-'),
                (string) ($h['sending_ip'] ?? '-'),
                (string) ($h['timestamp_utc'] ?? '-'),
                (string) ($h['trust_level'] ?? 'unknown')
            ), true, 8);
        }

        $pdf->addSectionTitle('6. Extracted URLs (' . count($snap['urls'] ?? []) . ')');
        foreach (array_slice($snap['urls'] ?? [], 0, 30) as $u) {
            $pdf->addParagraph(sprintf('%s (Host: %s | Location: %s)', (string) $u['redacted_url'], (string) $u['host'], (string) $u['source_location']), true, 8);
        }

        $pdf->addSectionTitle('7. Attachments & File Hashes (' . count($snap['attachments'] ?? []) . ')');
        foreach ($snap['attachments'] ?? [] as $att) {
            $pdf->addParagraph(sprintf('%s | %s | SHA-256: %s', (string) $att['filename'], (string) $att['detected_mime_type'], (string) $att['sha256_hash']), true, 8);
        }

        $pdf->addSectionTitle('8. Analytical Findings & Flagged Indicators');
        foreach ($snap['findings'] ?? [] as $f) {
            $pdf->addParagraph(sprintf('[%s] %s: %s', strtoupper((string) $f['severity']), (string) $f['title'], (string) $f['explanation']), false, 8);
        }
        foreach ($snap['flagged_artifacts'] ?? [] as $fl) {
            $pdf->addParagraph(sprintf('Flagged %s: %s (%s)', (string) $fl['indicator_type'], (string) $fl['normalized_value'], (string) $fl['reason']), true, 8);
        }

        $pdf->addSectionTitle('9. Threat Intelligence & Correlations');
        foreach ($snap['enrichments'] ?? [] as $en) {
            $pdf->addParagraph(sprintf('%s [%s %s]: %s (%s)', strtoupper((string) $en['provider_key']), (string) $en['indicator_type'], (string) $en['normalized_value'], (string) $en['status'], (string) $en['summary_text']), false, 8);
        }
        foreach ($snap['correlations'] ?? [] as $co) {
            $pdf->addParagraph(sprintf('Correlation: %s (%s) — %s', (string) $co['normalized_value'], (string) $co['match_source'], (string) $co['context_summary']), false, 8);
        }

        $pdf->addSectionTitle('10. Analyst Notes & Timeline');
        foreach ($snap['notes'] ?? [] as $n) {
            $pdf->addParagraph(sprintf('[%s] %s (%s): %s', (string) $n['visibility'], (string) ($n['author_name'] ?? 'Analyst'), (string) $n['created_at'], (string) $n['body']), false, 8);
        }

        return $pdf->output();
    }

    /** @param array<string, mixed> $snap */
    private function renderStandaloneHtml(string $title, array $snap): string
    {
        $e = static fn (?string $s): string => htmlspecialchars((string) $s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $inv = $snap['investigation'] ?? [];
        $res = $snap['resolution'] ?? [];
        $sr = $snap['sender_recipient'] ?? [];
        $em = $snap['email_metadata'] ?? [];
        $ev = $snap['evidence_integrity'] ?? [];

        $html = '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>' . $e($title) . '</title>'
            . '<style>body{font-family:Inter,system-ui,sans-serif;color:#1A1C21;background:#FFFFFF;margin:32px;line-height:1.5;font-size:13px;}'
            . 'h1{font-size:20px;border-bottom:2px solid #006BB4;padding-bottom:8px;}h2{font-size:15px;margin-top:22px;color:#006BB4;border-bottom:1px solid #D3DAE6;padding-bottom:4px;}'
            . 'table{width:100%;border-collapse:collapse;margin:8px 0;font-size:12px;}th,td{border:1px solid #D3DAE6;padding:6px 8px;text-align:left;vertical-align:top;}'
            . 'th{background:#F5F7FA;font-weight:600;}code,.mono{font-family:"Roboto Mono",monospace;font-size:11.5px;word-break:break-all;}'
            . '.meta{background:#F5F7FA;padding:12px;border:1px solid #D3DAE6;border-radius:4px;}</style></head><body>';

        $html .= '<h1>' . $e($title) . '</h1>';
        $html .= '<div class="meta"><strong>Organization:</strong> ' . $e($snap['organization']['name'] ?? '') . ' &nbsp;|&nbsp; '
            . '<strong>Case:</strong> <span class="mono">' . $e($inv['case_key'] ?? '') . '</span> &nbsp;|&nbsp; '
            . '<strong>Verdict:</strong> ' . $e(strtoupper((string) ($res['verdict'] ?? 'unknown'))) . ' &nbsp;|&nbsp; '
            . '<strong>Risk Score:</strong> ' . (int) ($res['risk_score'] ?? 0) . '/100 &nbsp;|&nbsp; '
            . '<strong>Artifact SHA-256:</strong> <span class="mono">' . $e($ev['sha256_hash'] ?? '') . '</span></div>';

        $html .= '<h2>1. Email &amp; Identity Overview</h2><table><tbody>'
            . '<tr><th>Subject</th><td>' . $e($em['subject'] ?? '') . '</td></tr>'
            . '<tr><th>From</th><td class="mono">' . $e(($sr['from_display_name'] ?? '') . ' <' . ($sr['from_address'] ?? '') . '>') . '</td></tr>'
            . '<tr><th>Return-Path / Reply-To</th><td class="mono">' . $e(($sr['return_path'] ?? '—') . ' / ' . ($sr['reply_to'] ?? '—')) . '</td></tr>'
            . '<tr><th>To / CC</th><td class="mono">' . $e(($sr['to'] ?? '—') . ' | ' . ($sr['cc'] ?? '—')) . '</td></tr>'
            . '<tr><th>Message-ID / Date (UTC)</th><td class="mono">' . $e(($em['message_id'] ?? '—') . ' | ' . ($em['message_date_utc'] ?? '—')) . '</td></tr>'
            . '</tbody></table>';

        $html .= '<h2>2. Email Authentication (SPF / DKIM / DMARC / ARC)</h2><table><thead><tr><th>Mechanism</th><th>Domain</th><th>Verdict</th><th>Alignment</th><th>Source</th><th>Explanation</th></tr></thead><tbody>';
        foreach ($snap['authentication'] ?? [] as $a) {
            $html .= '<tr><td>' . $e(strtoupper((string) $a['mechanism'])) . '</td><td class="mono">' . $e($a['evaluated_domain'] ?? '—') . '</td><td>' . $e($a['verdict']) . '</td><td>' . $e($a['alignment_status']) . '</td><td>' . $e($a['evidence_source']) . '</td><td>' . $e($a['explanation']) . '</td></tr>';
        }
        $html .= '</tbody></table>';

        $html .= '<h2>3. SMTP Relay Chain (' . count($snap['received_hops'] ?? []) . ' hops)</h2><table><thead><tr><th>Hop</th><th>From</th><th>By</th><th>IP</th><th>Time (UTC)</th><th>Trust</th></tr></thead><tbody>';
        foreach ($snap['received_hops'] ?? [] as $h) {
            $html .= '<tr><td>#' . (int) $h['hop_index'] . '</td><td class="mono">' . $e($h['from_host'] ?? '—') . '</td><td class="mono">' . $e($h['by_host'] ?? '—') . '</td><td class="mono">' . $e($h['sending_ip'] ?? '—') . '</td><td class="mono">' . $e($h['timestamp_utc'] ?? '—') . '</td><td>' . $e($h['trust_level']) . '</td></tr>';
        }
        $html .= '</tbody></table>';

        $html .= '<h2>4. Extracted URLs (' . count($snap['urls'] ?? []) . ')</h2><table><thead><tr><th>Redacted URL</th><th>Host</th><th>Source</th><th>Signals</th></tr></thead><tbody>';
        foreach ($snap['urls'] ?? [] as $u) {
            $sigs = json_decode((string) ($u['signals_json'] ?? '[]'), true) ?: [];
            $html .= '<tr><td class="mono">' . $e($u['redacted_url']) . '</td><td class="mono">' . $e($u['host']) . '</td><td>' . $e($u['source_location']) . '</td><td>' . $e(implode(', ', $sigs)) . '</td></tr>';
        }
        $html .= '</tbody></table>';

        $html .= '<h2>5. Attachments (' . count($snap['attachments'] ?? []) . ')</h2><table><thead><tr><th>Filename</th><th>Detected MIME</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>';
        foreach ($snap['attachments'] ?? [] as $att) {
            $html .= '<tr><td class="mono">' . $e($att['filename']) . '</td><td>' . $e($att['detected_mime_type']) . '</td><td>' . (int) $att['size_bytes'] . ' B</td><td class="mono">' . $e($att['sha256_hash']) . '</td></tr>';
        }
        $html .= '</tbody></table>';

        $html .= '<h2>6. Findings, Flagged Indicators &amp; Threat Intelligence</h2><table><thead><tr><th>Category</th><th>Severity</th><th>Title / Summary</th><th>Evidence</th></tr></thead><tbody>';
        foreach ($snap['findings'] ?? [] as $f) {
            $html .= '<tr><td>' . $e($f['category']) . '</td><td>' . $e($f['severity']) . '</td><td>' . $e($f['title']) . '</td><td>' . $e($f['explanation']) . '</td></tr>';
        }
        foreach ($snap['enrichments'] ?? [] as $en) {
            $html .= '<tr><td>Enrichment</td><td>' . $e($en['severity'] ?? 'info') . '</td><td class="mono">' . $e(strtoupper((string) $en['provider_key']) . ': ' . $en['normalized_value']) . '</td><td>' . $e($en['status'] . ' — ' . $en['summary_text']) . '</td></tr>';
        }
        $html .= '</tbody></table>';

        $html .= '<h2>7. Resolution, Notes &amp; Investigation Timeline</h2><table><thead><tr><th>Time (UTC)</th><th>Type</th><th>Actor</th><th>Summary</th></tr></thead><tbody>';
        foreach ($snap['timeline'] ?? [] as $evRow) {
            $html .= '<tr><td class="mono">' . $e($evRow['occurred_at']) . '</td><td>' . $e($evRow['event_type']) . '</td><td>' . $e($evRow['actor_name'] ?? 'System') . '</td><td>' . $e($evRow['summary']) . '</td></tr>';
        }
        $html .= '</tbody></table></body></html>';

        return $html;
    }
}
