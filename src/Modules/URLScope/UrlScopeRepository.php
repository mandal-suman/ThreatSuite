<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\URLScope;

use ThreatSuite\Core\Database;

class UrlScopeRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, mixed> $data */
    public function saveAnalysis(array $data): int
    {
        $this->db->execute(
            'INSERT INTO urlscope_analyses (
                analysis_uid, organization_id, case_id, original_url, redacted_url, normalized_url,
                scheme, host, punycode_host, port, path_str, parsed_parts_json, lexical_signals_json,
                redirect_hops_json, tls_metadata_json, redirect_inspected, ssrf_blocked, analyzed_by, analyzed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $data['analysis_uid'],
                $data['organization_id'],
                $data['case_id'],
                mb_substr((string) $data['original_url'], 0, 2048),
                mb_substr((string) $data['redacted_url'], 0, 2048),
                mb_substr((string) $data['normalized_url'], 0, 768),
                $data['scheme'],
                mb_substr((string) $data['host'], 0, 255),
                $data['punycode_host'],
                $data['port'],
                mb_substr((string) $data['path'], 0, 1024),
                json_encode($data['parsed_parts'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                json_encode($data['signals'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                json_encode($data['redirect_hops'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                $data['tls'] !== null ? json_encode($data['tls'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) : null,
                $data['redirect_inspected'] ? 1 : 0,
                $data['ssrf_blocked'] ? 1 : 0,
                $data['analyzed_by'],
                $data['analyzed_at'],
            ]
        );
        return (int) $this->db->lastInsertId();
    }

    /** @return list<array<string, mixed>> */
    public function listForOrg(int $organizationId, int $limit = 25): array
    {
        return $this->db->fetchAll(
            'SELECT u.*, c.case_key, c.title AS case_title, usr.full_name AS analyst_name
             FROM urlscope_analyses u
             INNER JOIN cases c ON c.id = u.case_id AND c.organization_id = u.organization_id
             LEFT JOIN users usr ON usr.id = u.analyzed_by
             WHERE u.organization_id = ?
             ORDER BY u.analyzed_at DESC, u.id DESC
             LIMIT ?',
            [$organizationId, $limit]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listForCase(int $caseId, int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT u.*, usr.full_name AS analyst_name
             FROM urlscope_analyses u
             LEFT JOIN users usr ON usr.id = u.analyzed_by
             WHERE u.case_id = ? AND u.organization_id = ?
             ORDER BY u.analyzed_at DESC, u.id DESC',
            [$caseId, $organizationId]
        );
    }

    /** @return array<string, mixed>|null */
    public function findByUidForOrg(string $uid, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT u.*, c.case_key, c.title AS case_title, usr.full_name AS analyst_name
             FROM urlscope_analyses u
             INNER JOIN cases c ON c.id = u.case_id AND c.organization_id = u.organization_id
             LEFT JOIN users usr ON usr.id = u.analyzed_by
             WHERE u.analysis_uid = ? AND u.organization_id = ? LIMIT 1',
            [$uid, $organizationId]
        );
    }
}
