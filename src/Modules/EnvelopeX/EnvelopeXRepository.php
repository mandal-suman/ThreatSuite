<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Core\Database;

class EnvelopeXRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, mixed> $data */
    public function saveAnalysis(array $data): int
    {
        $this->db->execute(
            'INSERT INTO envelopex_analyses (
                analysis_uid, organization_id, case_id, artifact_id, parser_version,
                subject, from_address, sender_domain, return_path, reply_to, message_id,
                auth_summary_json, headers_json, received_hops_json, urls_json, attachments_json, ips_json, findings_json,
                analyzed_by, analyzed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $data['analysis_uid'],
                $data['organization_id'],
                $data['case_id'],
                $data['artifact_id'],
                $data['parser_version'],
                $data['subject'],
                $data['from_address'],
                $data['sender_domain'],
                $data['return_path'],
                $data['reply_to'],
                $data['message_id'],
                json_encode($data['auth_summary'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                json_encode($data['headers'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                json_encode($data['received_hops'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                json_encode($data['urls'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                json_encode($data['attachments'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                json_encode($data['ips'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                json_encode($data['findings'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                $data['analyzed_by'],
                $data['analyzed_at'],
            ]
        );
        return (int) $this->db->lastInsertId();
    }

    public function recordParserRun(int $orgId, int $artifactId, int $caseId, string $moduleKey, string $version, string $status, int $durationMs, array $metrics, ?string $errorCode = null): void
    {
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s.u');
        $this->db->execute(
            'INSERT INTO parser_runs (organization_id, artifact_id, case_id, module_key, parser_version, status, duration_ms, quality_metrics_json, safe_error_code, started_at, completed_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$orgId, $artifactId, $caseId, $moduleKey, $version, $status, $durationMs, json_encode($metrics, JSON_UNESCAPED_SLASHES), $errorCode, $now, $now]
        );
        $this->db->execute(
            'UPDATE artifacts SET parser_status = ?, parser_version = ?, parsed_result_version = COALESCE(parsed_result_version, 0) + 1 WHERE id = ? AND organization_id = ?',
            [$status, $version, $artifactId, $orgId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listForOrg(int $organizationId, int $limit = 25): array
    {
        return $this->db->fetchAll(
            'SELECT e.id, e.analysis_uid, e.case_id, e.artifact_id, e.subject, e.from_address, e.sender_domain, e.parser_version, e.analyzed_at,
                    c.case_key, c.title AS case_title, a.original_filename, a.sha256_hash, u.full_name AS analyst_name
             FROM envelopex_analyses e
             INNER JOIN cases c ON c.id = e.case_id AND c.organization_id = e.organization_id
             INNER JOIN artifacts a ON a.id = e.artifact_id AND a.organization_id = e.organization_id
             LEFT JOIN users u ON u.id = e.analyzed_by
             WHERE e.organization_id = ?
             ORDER BY e.analyzed_at DESC, e.id DESC
             LIMIT ?',
            [$organizationId, $limit]
        );
    }

    /** @return array<string, mixed>|null */
    public function findByUidForOrg(string $uid, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT e.*, c.case_key, c.title AS case_title, a.artifact_uid, a.original_filename, a.sha256_hash, a.file_size, u.full_name AS analyst_name
             FROM envelopex_analyses e
             INNER JOIN cases c ON c.id = e.case_id AND c.organization_id = e.organization_id
             INNER JOIN artifacts a ON a.id = e.artifact_id AND a.organization_id = e.organization_id
             LEFT JOIN users u ON u.id = e.analyzed_by
             WHERE e.analysis_uid = ? AND e.organization_id = ? LIMIT 1',
            [$uid, $organizationId]
        );
    }
}
