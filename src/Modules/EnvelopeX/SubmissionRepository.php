<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Audit\AuditService;

class SubmissionRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    public function findDuplicateBySha256(int $organizationId, string $sha256): ?array
    {
        return $this->db->fetchOne(
            'SELECT id, submission_uid, case_id, subject, created_at FROM email_submissions WHERE organization_id = ? AND sha256_hash = ? ORDER BY id ASC LIMIT 1',
            [$organizationId, $sha256]
        );
    }

    /** @param array<string, mixed> $data */
    public function createSubmission(array $data): int
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'INSERT INTO email_submissions (
                submission_uid, organization_id, case_id, artifact_id, source_type,
                processing_status, resolution_status, verdict, severity,
                is_duplicate, duplicate_of_submission_id, assigned_analyst_id,
                parser_version, sha256_hash, created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $data['submission_uid'],
                (int) $data['organization_id'],
                (int) $data['case_id'],
                (int) $data['artifact_id'],
                $data['source_type'] ?? 'eml_upload',
                $data['processing_status'] ?? 'queued',
                'open',
                'unknown',
                $data['severity'] ?? 'medium',
                !empty($data['is_duplicate']) ? 1 : 0,
                $data['duplicate_of_submission_id'] ?? null,
                $data['assigned_analyst_id'] ?? null,
                $data['parser_version'] ?? '2.0.0',
                $data['sha256_hash'],
                $data['created_by'] ?? null,
                $now,
                $now,
            ]
        );
        return (int) $this->db->lastInsertId();
    }

    public function enqueueJob(int $organizationId, int $submissionId, string $jobType, string $idempotencyKey): string
    {
        $existing = $this->db->fetchOne(
            'SELECT job_uid FROM email_jobs WHERE organization_id = ? AND idempotency_key = ? LIMIT 1',
            [$organizationId, $idempotencyKey]
        );
        if ($existing !== null) {
            return (string) $existing['job_uid'];
        }
        $uid = AuditService::uuidV4();
        $this->db->execute(
            'INSERT INTO email_jobs (job_uid, organization_id, submission_id, job_type, idempotency_key, status, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)',
            [$uid, $organizationId, $submissionId, $jobType, $idempotencyKey, 'queued', gmdate('Y-m-d H:i:s')]
        );
        return $uid;
    }

    public function markJobRunning(int $organizationId, string $jobUid, string $workerId = 'web'): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $lockUntil = gmdate('Y-m-d H:i:s', time() + 120);
        $this->db->execute(
            'UPDATE email_jobs SET status = ?, attempts = attempts + 1, locked_by = ?, locked_until = ?, started_at = COALESCE(started_at, ?) WHERE organization_id = ? AND job_uid = ?',
            ['running', $workerId, $lockUntil, $now, $organizationId, $jobUid]
        );
    }

    public function markJobCompleted(int $organizationId, string $jobUid): void
    {
        $this->db->execute(
            'UPDATE email_jobs SET status = ?, locked_by = NULL, locked_until = NULL, completed_at = ? WHERE organization_id = ? AND job_uid = ?',
            ['completed', gmdate('Y-m-d H:i:s'), $organizationId, $jobUid]
        );
    }

    public function markJobFailed(int $organizationId, string $jobUid, string $error): void
    {
        $this->db->execute(
            "UPDATE email_jobs SET status = IF(attempts < max_attempts, 'retrying', 'failed'), locked_by = NULL, locked_until = ?, last_error = ? WHERE organization_id = ? AND job_uid = ?",
            [gmdate('Y-m-d H:i:s', time() + 60), mb_substr($error, 0, 500), $organizationId, $jobUid]
        );
    }

    /** @return list<array<string, mixed>> */
    public function claimPendingJobs(int $limit = 10, string $workerId = 'cli-worker'): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $rows = $this->db->fetchAll(
            "SELECT * FROM email_jobs
             WHERE (status IN ('queued', 'retrying') AND (locked_until IS NULL OR locked_until <= ?))
                OR (status = 'running' AND locked_until <= ?)
             ORDER BY created_at ASC, id ASC
             LIMIT ?",
            [$now, $now, $limit]
        );
        foreach ($rows as $row) {
            $this->markJobRunning((int) $row['organization_id'], (string) $row['job_uid'], $workerId);
        }
        return $rows;
    }

    public function recordEvent(int $organizationId, int $submissionId, ?int $actorUserId, string $eventType, string $summary, array $details = []): void
    {
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s.u');
        $this->db->execute(
            'INSERT INTO email_submission_events (organization_id, submission_id, actor_user_id, event_type, summary, details_json, occurred_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)',
            [
                $organizationId,
                $submissionId,
                $actorUserId,
                $eventType,
                mb_substr($summary, 0, 500),
                $details !== [] ? json_encode($details, JSON_UNESCAPED_SLASHES) : null,
                $now,
            ]
        );
    }

    /** @param array<string, mixed> $fields */
    public function updateParsedSummary(int $organizationId, int $submissionId, array $fields): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'UPDATE email_submissions SET
                processing_status = ?,
                parser_version = ?,
                subject = ?,
                from_display_name = ?,
                from_address = ?,
                sender_domain = ?,
                sender_header_address = ?,
                return_path = ?,
                reply_to = ?,
                to_addresses = ?,
                cc_addresses = ?,
                message_id = ?,
                in_reply_to = ?,
                references_header = ?,
                message_date_utc = ?,
                mime_version = ?,
                content_type = ?,
                body_text_sha256 = ?,
                risk_score = ?,
                severity = ?,
                error_summary = ?,
                processing_ms = ?,
                analyzed_at = ?,
                updated_at = ?
             WHERE id = ? AND organization_id = ?',
            [
                $fields['processing_status'],
                $fields['parser_version'],
                $fields['subject'],
                $fields['from_display_name'],
                $fields['from_address'],
                $fields['sender_domain'],
                $fields['sender_header_address'],
                $fields['return_path'],
                $fields['reply_to'],
                $fields['to_addresses'],
                $fields['cc_addresses'],
                $fields['message_id'],
                $fields['in_reply_to'],
                $fields['references_header'],
                $fields['message_date_utc'],
                $fields['mime_version'],
                $fields['content_type'],
                $fields['body_text_sha256'],
                (int) ($fields['risk_score'] ?? 0),
                $fields['severity'] ?? 'informational',
                $fields['error_summary'],
                (int) ($fields['processing_ms'] ?? 0),
                $now,
                $now,
                $submissionId,
                $organizationId,
            ]
        );
    }

    public function clearDerivedChildrenForReprocess(int $organizationId, int $submissionId): void
    {
        foreach ([
            'email_headers',
            'email_received_hops',
            'email_authentication_results',
            'email_mime_parts',
            'email_urls',
            'email_attachments',
            'email_findings',
        ] as $tbl) {
            $this->db->execute("DELETE FROM {$tbl} WHERE organization_id = ? AND submission_id = ?", [$organizationId, $submissionId]);
        }
    }

    /** @param list<array<string, mixed>> $headers */
    public function insertHeaders(int $organizationId, int $submissionId, array $headers): void
    {
        foreach ($headers as $h) {
            $this->db->execute(
                'INSERT INTO email_headers (
                    organization_id, submission_id, header_order, header_name, header_name_lower,
                    raw_value, decoded_value, is_x_header, x_category, provider_hint,
                    is_malformed, is_suspicious, suspicion_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $organizationId,
                    $submissionId,
                    (int) $h['order'],
                    mb_substr((string) $h['name'], 0, 255),
                    mb_substr((string) $h['name_lower'], 0, 255),
                    (string) $h['raw_value'],
                    $h['decoded_value'] ?? null,
                    !empty($h['is_x_header']) ? 1 : 0,
                    $h['x_category'] ?? null,
                    $h['provider_hint'] ?? null,
                    !empty($h['is_malformed']) ? 1 : 0,
                    !empty($h['is_suspicious']) ? 1 : 0,
                    isset($h['suspicion_reason']) ? mb_substr((string) $h['suspicion_reason'], 0, 500) : null,
                ]
            );
        }
    }

    /** @param list<array<string, mixed>> $hops */
    public function insertReceivedHops(int $organizationId, int $submissionId, array $hops): void
    {
        foreach ($hops as $hop) {
            $this->db->execute(
                'INSERT INTO email_received_hops (
                    organization_id, submission_id, hop_index, chronological_order,
                    from_host, by_host, sending_ip, receiving_ip, ips_json, is_private_ip,
                    protocol, tls_info, timestamp_raw, timestamp_utc, trust_level, trust_reason,
                    rdns_hostname, geo_summary, clock_skew_warning, delay_seconds, raw_header
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $organizationId,
                    $submissionId,
                    (int) $hop['hop_index'],
                    (int) $hop['chronological_order'],
                    $hop['from_host'] ?? null,
                    $hop['by_host'] ?? null,
                    $hop['sending_ip'] ?? null,
                    $hop['receiving_ip'] ?? null,
                    json_encode($hop['ips'] ?? [], JSON_UNESCAPED_SLASHES),
                    !empty($hop['is_private_ip']) ? 1 : 0,
                    $hop['protocol'] ?? null,
                    $hop['tls_info'] ?? null,
                    isset($hop['timestamp_raw']) ? mb_substr((string) $hop['timestamp_raw'], 0, 255) : null,
                    $hop['timestamp_utc'] ?? null,
                    $hop['trust_level'] ?? 'unknown',
                    isset($hop['trust_reason']) ? mb_substr((string) $hop['trust_reason'], 0, 500) : null,
                    $hop['rdns_hostname'] ?? null,
                    $hop['geo_summary'] ?? null,
                    !empty($hop['clock_skew_warning']) ? 1 : 0,
                    $hop['delay_seconds'] ?? null,
                    (string) ($hop['raw'] ?? ''),
                ]
            );
        }
    }

    /** @param list<array<string, mixed>> $authRows */
    public function insertAuthResults(int $organizationId, int $submissionId, array $authRows): void
    {
        foreach ($authRows as $row) {
            $this->db->execute(
                'INSERT INTO email_authentication_results (
                    organization_id, submission_id, mechanism, selector, evaluated_domain,
                    verdict, alignment_status, evidence_source, policy_raw, details_json, explanation, verified_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $organizationId,
                    $submissionId,
                    $row['mechanism'],
                    $row['selector'] ?? null,
                    $row['evaluated_domain'] ?? null,
                    mb_substr((string) $row['verdict'], 0, 48),
                    $row['alignment_status'] ?? 'not_applicable',
                    $row['evidence_source'] ?? 'header_claimed',
                    $row['policy_raw'] ?? null,
                    !empty($row['details']) ? json_encode($row['details'], JSON_UNESCAPED_SLASHES) : null,
                    mb_substr((string) $row['explanation'], 0, 768),
                    $row['verified_at'] ?? gmdate('Y-m-d H:i:s'),
                ]
            );
        }
    }

    /** @param list<array<string, mixed>> $parts */
    public function insertMimeParts(int $organizationId, int $submissionId, array $parts): void
    {
        foreach ($parts as $p) {
            $this->db->execute(
                'INSERT INTO email_mime_parts (
                    organization_id, submission_id, part_index, parent_part_index, depth,
                    mime_type, charset, content_transfer_encoding, content_disposition, content_id,
                    filename, size_bytes, is_body_text, is_body_html, is_attachment, is_inline,
                    content_sha256, decoded_text
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $organizationId,
                    $submissionId,
                    (int) $p['part_index'],
                    $p['parent_part_index'] ?? null,
                    (int) ($p['depth'] ?? 0),
                    mb_substr((string) $p['mime_type'], 0, 128),
                    $p['charset'] ?? null,
                    $p['cte'] ?? null,
                    $p['disposition'] ?? null,
                    $p['content_id'] ?? null,
                    isset($p['filename']) ? mb_substr((string) $p['filename'], 0, 255) : null,
                    (int) ($p['size_bytes'] ?? 0),
                    !empty($p['is_body_text']) ? 1 : 0,
                    !empty($p['is_body_html']) ? 1 : 0,
                    !empty($p['is_attachment']) ? 1 : 0,
                    !empty($p['is_inline']) ? 1 : 0,
                    $p['content_sha256'] ?? null,
                    $p['decoded_text'] ?? null,
                ]
            );
        }
    }

    /** @param list<array<string, mixed>> $urls */
    public function insertUrls(int $organizationId, int $submissionId, array $urls): void
    {
        foreach ($urls as $u) {
            $this->db->execute(
                'INSERT INTO email_urls (
                    organization_id, submission_id, source_location, anchor_text,
                    original_url, redacted_url, normalized_url, scheme, host, subdomain, domain, tld,
                    port, path_str, query_str, fragment_str, punycode_host,
                    is_ip_literal, is_shortener, domain_mismatch, signals_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $organizationId,
                    $submissionId,
                    mb_substr((string) ($u['extracted_from'] ?? 'body'), 0, 64),
                    isset($u['anchor_text']) ? mb_substr((string) $u['anchor_text'], 0, 500) : null,
                    mb_substr((string) $u['original_url'], 0, 2048),
                    mb_substr((string) $u['redacted_url'], 0, 2048),
                    mb_substr((string) $u['normalized_url'], 0, 768),
                    mb_substr((string) $u['scheme'], 0, 16),
                    mb_substr((string) $u['host'], 0, 255),
                    $u['subdomain'] ?? null,
                    $u['domain'] ?? null,
                    $u['tld'] ?? null,
                    $u['port'] ?? null,
                    mb_substr((string) ($u['path_str'] ?? '/'), 0, 1024),
                    isset($u['query_str']) ? mb_substr((string) $u['query_str'], 0, 1024) : null,
                    isset($u['fragment_str']) ? mb_substr((string) $u['fragment_str'], 0, 255) : null,
                    $u['punycode_host'] ?? null,
                    !empty($u['is_ip_literal']) ? 1 : 0,
                    !empty($u['is_shortener']) ? 1 : 0,
                    !empty($u['domain_mismatch']) ? 1 : 0,
                    json_encode($u['signals'] ?? [], JSON_UNESCAPED_SLASHES),
                ]
            );
        }
    }

    /**
     * @param array<string, mixed> $att
     * @param array<string, mixed> $analysis
     */
    public function insertAttachmentWithAnalysis(int $organizationId, int $submissionId, array $att, array $analysis): int
    {
        $uid = AuditService::uuidV4();
        $this->db->execute(
            'INSERT INTO email_attachments (
                attachment_uid, organization_id, submission_id, part_index, filename, extension,
                declared_mime_type, detected_mime_type, mime_mismatch, size_bytes,
                content_disposition, content_id, is_inline, sha256_hash, sha1_hash, md5_hash, quarantine_storage_key
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $uid,
                $organizationId,
                $submissionId,
                (int) ($att['part_index'] ?? 0),
                mb_substr((string) $att['filename'], 0, 255),
                isset($att['extension']) ? mb_substr((string) $att['extension'], 0, 32) : null,
                mb_substr((string) $att['declared_mime_type'], 0, 128),
                mb_substr((string) $att['detected_mime_type'], 0, 128),
                !empty($att['mime_mismatch']) ? 1 : 0,
                (int) ($att['size_bytes'] ?? 0),
                $att['content_disposition'] ?? null,
                $att['content_id'] ?? null,
                !empty($att['is_inline']) ? 1 : 0,
                $att['sha256'],
                $att['sha1'],
                $att['md5'],
                $att['quarantine_storage_key'] ?? null,
            ]
        );
        $attId = (int) $this->db->lastInsertId();

        $this->db->execute(
            'INSERT INTO email_attachment_analysis (
                organization_id, attachment_id, submission_id, analysis_category,
                metadata_json, strings_preview_json, extracted_iocs_json, risk_signals_json,
                analyzer_version, analyzed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $organizationId,
                $attId,
                $submissionId,
                $analysis['category'] ?? 'generic',
                json_encode($analysis['metadata'] ?? [], JSON_UNESCAPED_SLASHES),
                json_encode($analysis['strings_preview'] ?? [], JSON_UNESCAPED_SLASHES),
                json_encode($analysis['extracted_iocs'] ?? [], JSON_UNESCAPED_SLASHES),
                json_encode($analysis['risk_signals'] ?? [], JSON_UNESCAPED_SLASHES),
                $analysis['analyzer_version'] ?? '1.0.0',
                gmdate('Y-m-d H:i:s'),
            ]
        );

        return $attId;
    }

    /** @param list<array<string, mixed>> $findings */
    public function insertFindings(int $organizationId, int $submissionId, ?int $artifactId, array $findings): void
    {
        $now = gmdate('Y-m-d H:i:s');
        foreach ($findings as $f) {
            $this->db->execute(
                'INSERT INTO email_findings (
                    finding_uid, organization_id, submission_id, artifact_id, category,
                    code, title, observed_value, normalized_value, source_location,
                    technical_result, severity, confidence, evidence_ref, explanation,
                    risk_points, analyzer_version, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    AuditService::uuidV4(),
                    $organizationId,
                    $submissionId,
                    $artifactId,
                    $f['category'] ?? 'identity',
                    mb_substr((string) $f['code'], 0, 64),
                    mb_substr((string) $f['title'], 0, 255),
                    isset($f['observed_value']) ? mb_substr((string) $f['observed_value'], 0, 500) : null,
                    isset($f['normalized_value']) ? mb_substr((string) $f['normalized_value'], 0, 500) : null,
                    mb_substr((string) ($f['source_location'] ?? 'headers'), 0, 128),
                    mb_substr((string) ($f['technical_result'] ?? $f['title']), 0, 255),
                    $f['severity'] ?? 'informational',
                    $f['confidence'] ?? null,
                    $f['evidence_ref'] ?? null,
                    (string) $f['explanation'],
                    (int) ($f['risk_points'] ?? 0),
                    $f['analyzer_version'] ?? '2.0.0',
                    $now,
                ]
            );
        }
    }

    /** @return array<string, mixed>|null */
    public function findByUidForOrg(string $uid, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT s.*, c.case_key, c.title AS case_title,
                    a.artifact_uid, a.original_filename, a.file_size, a.storage_key, a.integrity_status,
                    assignee.full_name AS assigned_analyst_name,
                    creator.full_name AS creator_name,
                    resolver.full_name AS resolver_name,
                    dup.submission_uid AS duplicate_of_uid
             FROM email_submissions s
             INNER JOIN cases c ON c.id = s.case_id AND c.organization_id = s.organization_id
             INNER JOIN artifacts a ON a.id = s.artifact_id AND a.organization_id = s.organization_id
             LEFT JOIN users assignee ON assignee.id = s.assigned_analyst_id
             LEFT JOIN users creator ON creator.id = s.created_by
             LEFT JOIN users resolver ON resolver.id = s.resolved_by
             LEFT JOIN email_submissions dup ON dup.id = s.duplicate_of_submission_id
             WHERE s.submission_uid = ? AND s.organization_id = ?
             LIMIT 1',
            [$uid, $organizationId]
        );
    }

    /** @return array<string, mixed>|null */
    public function findByIdForOrg(int $id, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT * FROM email_submissions WHERE id = ? AND organization_id = ? LIMIT 1',
            [$id, $organizationId]
        );
    }

    /** @return array<string, list<array<string, mixed>>> */
    public function loadSubmissionBundle(int $organizationId, int $submissionId): array
    {
        return [
            'headers' => $this->db->fetchAll('SELECT * FROM email_headers WHERE organization_id = ? AND submission_id = ? ORDER BY header_order ASC, id ASC', [$organizationId, $submissionId]),
            'hops' => $this->db->fetchAll('SELECT * FROM email_received_hops WHERE organization_id = ? AND submission_id = ? ORDER BY chronological_order ASC, id ASC', [$organizationId, $submissionId]),
            'auth' => $this->db->fetchAll('SELECT * FROM email_authentication_results WHERE organization_id = ? AND submission_id = ? ORDER BY id ASC', [$organizationId, $submissionId]),
            'parts' => $this->db->fetchAll('SELECT * FROM email_mime_parts WHERE organization_id = ? AND submission_id = ? ORDER BY part_index ASC, id ASC', [$organizationId, $submissionId]),
            'urls' => $this->db->fetchAll('SELECT * FROM email_urls WHERE organization_id = ? AND submission_id = ? ORDER BY id ASC', [$organizationId, $submissionId]),
            'attachments' => $this->db->fetchAll(
                'SELECT att.*, aa.analysis_category, aa.metadata_json, aa.strings_preview_json, aa.extracted_iocs_json, aa.risk_signals_json
                 FROM email_attachments att
                 LEFT JOIN email_attachment_analysis aa ON aa.attachment_id = att.id AND aa.organization_id = att.organization_id
                 WHERE att.organization_id = ? AND att.submission_id = ?
                 ORDER BY att.part_index ASC, att.id ASC',
                [$organizationId, $submissionId]
            ),
            'findings' => $this->db->fetchAll('SELECT * FROM email_findings WHERE organization_id = ? AND submission_id = ? ORDER BY risk_points DESC, id ASC', [$organizationId, $submissionId]),
            'flagged' => $this->db->fetchAll(
                'SELECT f.*, u.full_name AS flagged_by_name
                 FROM email_flagged_artifacts f
                 LEFT JOIN users u ON u.id = f.flagged_by
                 WHERE f.organization_id = ? AND f.submission_id = ? ORDER BY f.flagged_at DESC',
                [$organizationId, $submissionId]
            ),
            'enrichments' => $this->db->fetchAll('SELECT * FROM email_enrichment_results WHERE organization_id = ? AND submission_id = ? ORDER BY queried_at DESC, id DESC', [$organizationId, $submissionId]),
            'verdicts' => $this->db->fetchAll(
                'SELECT v.*, u.full_name AS actor_name
                 FROM email_verdicts v LEFT JOIN users u ON u.id = v.actor_user_id
                 WHERE v.organization_id = ? AND v.submission_id = ? ORDER BY v.changed_at DESC, v.id DESC',
                [$organizationId, $submissionId]
            ),
            'notes' => $this->db->fetchAll(
                'SELECT n.*, u.full_name AS author_name
                 FROM email_notes n LEFT JOIN users u ON u.id = n.author_user_id
                 WHERE n.organization_id = ? AND n.submission_id = ? ORDER BY n.created_at DESC, n.id DESC',
                [$organizationId, $submissionId]
            ),
            'tags' => $this->db->fetchAll('SELECT * FROM email_tags WHERE organization_id = ? AND submission_id = ? ORDER BY tag ASC', [$organizationId, $submissionId]),
            'events' => $this->db->fetchAll(
                'SELECT ev.*, u.full_name AS actor_name
                 FROM email_submission_events ev LEFT JOIN users u ON u.id = ev.actor_user_id
                 WHERE ev.organization_id = ? AND ev.submission_id = ? ORDER BY ev.occurred_at DESC, ev.id DESC',
                [$organizationId, $submissionId]
            ),
            'reports' => $this->db->fetchAll(
                'SELECT r.report_uid, r.version_number, r.title, r.sha256_hash, r.parser_version, r.generated_at, u.full_name AS generated_by_name
                 FROM email_report_snapshots r LEFT JOIN users u ON u.id = r.generated_by
                 WHERE r.organization_id = ? AND r.submission_id = ? ORDER BY r.version_number DESC',
                [$organizationId, $submissionId]
            ),
            'jobs' => $this->db->fetchAll('SELECT * FROM email_jobs WHERE organization_id = ? AND submission_id = ? ORDER BY id DESC LIMIT 10', [$organizationId, $submissionId]),
        ];
    }

    /** @return array<string, mixed>|null */
    public function findAttachmentByUidForOrg(string $attachmentUid, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT att.*, s.case_id, s.submission_uid
             FROM email_attachments att
             INNER JOIN email_submissions s ON s.id = att.submission_id AND s.organization_id = att.organization_id
             WHERE att.attachment_uid = ? AND att.organization_id = ? LIMIT 1',
            [$attachmentUid, $organizationId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listTrustedRelays(int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT * FROM email_trusted_relays WHERE organization_id = ? ORDER BY id DESC',
            [$organizationId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listRelatedSubmissions(int $organizationId, int $excludeId, ?string $sha256, ?string $senderDomain, ?string $messageId): array
    {
        $conds = [];
        $params = [$organizationId, $excludeId];
        if ($sha256 !== null && $sha256 !== '') {
            $conds[] = 's.sha256_hash = ?';
            $params[] = $sha256;
        }
        if ($senderDomain !== null && $senderDomain !== '') {
            $conds[] = 's.sender_domain = ?';
            $params[] = $senderDomain;
        }
        if ($messageId !== null && $messageId !== '') {
            $conds[] = 's.message_id = ?';
            $params[] = $messageId;
        }
        if ($conds === []) {
            return [];
        }
        $orSql = implode(' OR ', $conds);
        return $this->db->fetchAll(
            "SELECT s.submission_uid, s.subject, s.from_address, s.verdict, s.severity, s.created_at, c.case_key
             FROM email_submissions s
             INNER JOIN cases c ON c.id = s.case_id AND c.organization_id = s.organization_id
             WHERE s.organization_id = ? AND s.id != ? AND ({$orSql})
             ORDER BY s.created_at DESC
             LIMIT 12",
            $params
        );
    }
}
