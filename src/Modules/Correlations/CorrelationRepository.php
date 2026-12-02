<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Correlations;

use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Audit\AuditService;

class CorrelationRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, mixed> $data */
    public function upsertCorrelation(array $data): bool
    {
        $orgId = (int) $data['organization_id'];
        $caseId = (int) $data['case_id'];
        $artifactId = $data['artifact_id'] !== null ? (int) $data['artifact_id'] : null;
        $sourceModule = (string) $data['source_module'];
        $type = (string) $data['indicator_type'];
        $normalized = (string) $data['normalized_value'];
        $matchSource = (string) $data['match_source'];
        $matchedIocId = $data['matched_ioc_id'] !== null ? (int) $data['matched_ioc_id'] : null;
        $relatedCaseId = $data['related_case_id'] !== null ? (int) $data['related_case_id'] : null;

        $correlationKey = self::buildCorrelationKey(
            $orgId,
            $caseId,
            $artifactId,
            $sourceModule,
            $type,
            $normalized,
            $matchSource,
            $matchedIocId,
            $relatedCaseId
        );

        $now = gmdate('Y-m-d H:i:s');
        $existing = $this->db->fetchOne(
            'SELECT id FROM correlations WHERE organization_id = ? AND correlation_key = ? LIMIT 1',
            [$orgId, $correlationKey]
        );

        if ($existing !== null) {
            $this->db->execute(
                'UPDATE correlations SET last_matched_at = ? WHERE id = ? AND organization_id = ?',
                [$now, (int) $existing['id'], $orgId]
            );
            return false;
        }

        $this->db->execute(
            'INSERT INTO correlations (
                correlation_uid, correlation_key, organization_id, case_id, artifact_id,
                source_module, indicator_type, normalized_value, original_value,
                match_source, matched_ioc_id, related_case_id, related_artifact_id,
                context_summary, rule_version, disposition, first_matched_at, last_matched_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                AuditService::uuidV4(),
                $correlationKey,
                $orgId,
                $caseId,
                $artifactId,
                $sourceModule,
                $type,
                $normalized,
                $data['original_value'],
                $matchSource,
                $matchedIocId,
                $relatedCaseId,
                $data['related_artifact_id'] ?? null,
                mb_substr((string) $data['context_summary'], 0, 500),
                $data['rule_version'] ?? '1.0.0',
                'needs_review',
                $now,
                $now,
            ]
        );
        return true;
    }

    public static function buildCorrelationKey(
        int $orgId,
        int $caseId,
        ?int $artifactId,
        string $sourceModule,
        string $type,
        string $normalized,
        string $matchSource,
        ?int $matchedIocId,
        ?int $relatedCaseId
    ): string {
        return hash('sha256', implode('|', [
            (string) $orgId,
            (string) $caseId,
            (string) ($artifactId ?? 'null'),
            $sourceModule,
            $type,
            $normalized,
            $matchSource,
            (string) ($matchedIocId ?? 'null'),
            (string) ($relatedCaseId ?? 'null'),
        ]));
    }

    /** @param array<string, mixed> $filters
     *  @return array{items: list<array<string, mixed>>, total: int}
     */
    public function searchForOrg(int $organizationId, array $filters, int $limit = 30, int $offset = 0): array
    {
        $where = ['co.organization_id = ?'];
        $params = [$organizationId];

        if (!empty($filters['case_id'])) {
            $where[] = 'co.case_id = ?';
            $params[] = (int) $filters['case_id'];
        }
        if (!empty($filters['source_module'])) {
            $where[] = 'co.source_module = ?';
            $params[] = (string) $filters['source_module'];
        }
        if (!empty($filters['indicator_type'])) {
            $where[] = 'co.indicator_type = ?';
            $params[] = (string) $filters['indicator_type'];
        }
        if (!empty($filters['disposition'])) {
            $where[] = 'co.disposition = ?';
            $params[] = (string) $filters['disposition'];
        }
        if (!empty($filters['q'])) {
            $where[] = '(co.normalized_value LIKE ? OR co.context_summary LIKE ? OR c.case_key LIKE ?)';
            $term = '%' . (string) $filters['q'] . '%';
            $params[] = $term;
            $params[] = $term;
            $params[] = $term;
        }

        $whereSql = implode(' AND ', $where);
        $countRow = $this->db->fetchOne(
            "SELECT COUNT(*) AS cnt FROM correlations co INNER JOIN cases c ON c.id = co.case_id WHERE {$whereSql}",
            $params
        );
        $total = (int) ($countRow['cnt'] ?? 0);

        $sql = "SELECT co.*,
                       c.case_key, c.title AS case_title,
                       rc.case_key AS related_case_key,
                       i.ioc_uid, i.threat_level AS ioc_threat_level, i.confidence AS ioc_confidence, i.disposition AS ioc_disposition,
                       a.artifact_uid, a.original_filename
                FROM correlations co
                INNER JOIN cases c ON c.id = co.case_id AND c.organization_id = co.organization_id
                LEFT JOIN cases rc ON rc.id = co.related_case_id AND rc.organization_id = co.organization_id
                LEFT JOIN iocs i ON i.id = co.matched_ioc_id AND i.organization_id = co.organization_id
                LEFT JOIN artifacts a ON a.id = co.artifact_id AND a.organization_id = co.organization_id
                WHERE {$whereSql}
                ORDER BY co.last_matched_at DESC, co.id DESC
                LIMIT ? OFFSET ?";
        $items = $this->db->fetchAll($sql, array_merge($params, [$limit, $offset]));

        return ['items' => $items, 'total' => $total];
    }

    /** @return list<array<string, mixed>> */
    public function listForCase(int $caseId, int $organizationId): array
    {
        return $this->searchForOrg($organizationId, ['case_id' => $caseId], 200, 0)['items'];
    }

    /** @return array<string, mixed>|null */
    public function findByUidForOrg(string $uid, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT * FROM correlations WHERE correlation_uid = ? AND organization_id = ? LIMIT 1',
            [$uid, $organizationId]
        );
    }

    public function updateDisposition(string $uid, int $organizationId, string $disposition, string $reason, int $actorUserId): void
    {
        $this->db->execute(
            'UPDATE correlations SET disposition = ?, disposition_reason = ?, disposition_by = ?, disposition_at = ?
             WHERE correlation_uid = ? AND organization_id = ?',
            [$disposition, $reason !== '' ? $reason : null, $actorUserId, gmdate('Y-m-d H:i:s'), $uid, $organizationId]
        );
    }

    public function countForOrg(int $organizationId): int
    {
        $row = $this->db->fetchOne('SELECT COUNT(*) AS cnt FROM correlations WHERE organization_id = ?', [$organizationId]);
        return (int) ($row['cnt'] ?? 0);
    }

    /**
     * Lightweight tenant-scoped alert summary for topbar notification tray.
     *
     * @return array{count: int, items: list<array<string, mixed>>}
     */
    public function getNeedsReviewSummary(int $organizationId, int $limit = 5): array
    {
        $countRow = $this->db->fetchOne(
            "SELECT COUNT(*) AS cnt FROM correlations WHERE organization_id = ? AND disposition = 'needs_review'",
            [$organizationId]
        );
        $items = $this->db->fetchAll(
            "SELECT co.correlation_uid, co.indicator_type, co.normalized_value, co.source_module, co.last_matched_at,
                    co.case_id, c.case_key
             FROM correlations co
             INNER JOIN cases c ON c.id = co.case_id AND c.organization_id = co.organization_id
             WHERE co.organization_id = ? AND co.disposition = 'needs_review'
             ORDER BY co.last_matched_at DESC, co.id DESC
             LIMIT ?",
            [$organizationId, $limit]
        );
        return [
            'count' => (int) ($countRow['cnt'] ?? 0),
            'items' => $items,
        ];
    }
}
