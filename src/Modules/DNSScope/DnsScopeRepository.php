<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\DNSScope;

use ThreatSuite\Core\Database;

class DnsScopeRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, mixed> $data */
    public function saveAnalysis(array $data): int
    {
        $this->db->execute(
            'INSERT INTO dnsscope_analyses (
                analysis_uid, organization_id, case_id, query_target, query_kind, resolver_key,
                response_status, dnssec_ad, records_json, spf_analysis_json, dmarc_analysis_json,
                dkim_analysis_json, heuristics_json, analyzed_by, analyzed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $data['analysis_uid'],
                $data['organization_id'],
                $data['case_id'],
                $data['query_target'],
                $data['query_kind'],
                $data['resolver_key'],
                $data['response_status'],
                $data['dnssec_ad'] === null ? null : ($data['dnssec_ad'] ? 1 : 0),
                json_encode($data['records'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                json_encode($data['spf_analysis'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                json_encode($data['dmarc_analysis'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                $data['dkim_analysis'] !== null ? json_encode($data['dkim_analysis'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) : null,
                json_encode($data['heuristics'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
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
            'SELECT d.*, c.case_key, c.title AS case_title, u.full_name AS analyst_name
             FROM dnsscope_analyses d
             INNER JOIN cases c ON c.id = d.case_id AND c.organization_id = d.organization_id
             LEFT JOIN users u ON u.id = d.analyzed_by
             WHERE d.organization_id = ?
             ORDER BY d.analyzed_at DESC, d.id DESC
             LIMIT ?',
            [$organizationId, $limit]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listForCase(int $caseId, int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT d.*, u.full_name AS analyst_name
             FROM dnsscope_analyses d
             LEFT JOIN users u ON u.id = d.analyzed_by
             WHERE d.case_id = ? AND d.organization_id = ?
             ORDER BY d.analyzed_at DESC, d.id DESC',
            [$caseId, $organizationId]
        );
    }

    /** @return array<string, mixed>|null */
    public function findByUidForOrg(string $uid, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT d.*, c.case_key, c.title AS case_title, u.full_name AS analyst_name
             FROM dnsscope_analyses d
             INNER JOIN cases c ON c.id = d.case_id AND c.organization_id = d.organization_id
             LEFT JOIN users u ON u.id = d.analyzed_by
             WHERE d.analysis_uid = ? AND d.organization_id = ? LIMIT 1',
            [$uid, $organizationId]
        );
    }
}
