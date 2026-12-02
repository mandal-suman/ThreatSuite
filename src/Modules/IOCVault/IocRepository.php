<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\IOCVault;

use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Audit\AuditService;

class IocRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    /**
     * Upsert canonical IOC scoped by (organization_id, indicator_type, normalized_value).
     * Never overwrites earliest first_seen_at with a later timestamp (IOC-11).
     *
     * @param array<string, mixed> $data
     * @return array{ioc_id: int, ioc_uid: string, created: bool}
     */
    public function upsertCanonicalIoc(array $data): array
    {
        return $this->db->transaction(function (Database $db) use ($data): array {
            $orgId = (int) $data['organization_id'];
            $type = (string) $data['indicator_type'];
            $norm = (string) $data['normalized_value'];
            $now = gmdate('Y-m-d H:i:s');

            $existing = $db->fetchOne(
                'SELECT id, ioc_uid, first_seen_at, last_seen_at, tags_json FROM iocs
                 WHERE organization_id = ? AND indicator_type = ? AND normalized_value = ? LIMIT 1 FOR UPDATE',
                [$orgId, $type, $norm]
            );

            $firstSeen = (string) ($data['first_seen_at'] ?? $now);
            $lastSeen = (string) ($data['last_seen_at'] ?? $firstSeen);
            $tags = is_array($data['tags'] ?? null) ? array_values(array_unique(array_filter($data['tags']))) : [];

            if ($existing === null) {
                $uid = AuditService::uuidV4();
                $db->execute(
                    'INSERT INTO iocs (
                        ioc_uid, organization_id, indicator_type, original_value, normalized_value,
                        is_private_or_reserved, threat_level, confidence, tlp, disposition,
                        tags_json, source_provider, source_reference, ingestion_method, import_batch_uid,
                        first_seen_at, last_seen_at, analyst_notes, created_by, updated_by, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    [
                        $uid,
                        $orgId,
                        $type,
                        $data['original_value'],
                        $norm,
                        ($data['is_private_or_reserved'] ?? false) ? 1 : 0,
                        $data['threat_level'] ?? 'medium',
                        (int) ($data['confidence'] ?? 50),
                        $data['tlp'] ?? 'TLP:AMBER',
                        $data['disposition'] ?? 'active',
                        json_encode($tags, JSON_UNESCAPED_SLASHES),
                        $data['source_provider'] ?? 'local_analyst',
                        $data['source_reference'] ?? null,
                        $data['ingestion_method'] ?? 'manual',
                        $data['import_batch_uid'] ?? null,
                        $firstSeen,
                        $lastSeen,
                        $data['analyst_notes'] ?? null,
                        $data['actor_user_id'] ?? null,
                        $data['actor_user_id'] ?? null,
                        $now,
                        $now,
                    ]
                );
                return ['ioc_id' => (int) $db->lastInsertId(), 'ioc_uid' => $uid, 'created' => true];
            }

            $existingTags = json_decode((string) ($existing['tags_json'] ?? '[]'), true);
            $mergedTags = array_values(array_unique(array_merge(is_array($existingTags) ? $existingTags : [], $tags)));
            $minFirst = strcmp($firstSeen, (string) $existing['first_seen_at']) < 0 ? $firstSeen : (string) $existing['first_seen_at'];
            $maxLast = strcmp($lastSeen, (string) $existing['last_seen_at']) > 0 ? $lastSeen : (string) $existing['last_seen_at'];

            $db->execute(
                'UPDATE iocs SET tags_json = ?, first_seen_at = ?, last_seen_at = ?, updated_by = ?, updated_at = ?
                 WHERE id = ? AND organization_id = ?',
                [
                    json_encode($mergedTags, JSON_UNESCAPED_SLASHES),
                    $minFirst,
                    $maxLast,
                    $data['actor_user_id'] ?? null,
                    $now,
                    (int) $existing['id'],
                    $orgId,
                ]
            );

            return ['ioc_id' => (int) $existing['id'], 'ioc_uid' => (string) $existing['ioc_uid'], 'created' => false];
        });
    }

    public function recordSightingIdempotent(
        int $organizationId,
        int $iocId,
        ?int $caseId,
        ?int $artifactId,
        string $sourceModule,
        string $originalValue,
        string $normalizedValue,
        string $fieldContext,
        ?int $lineReference,
        string $observedAtUtc,
        ?int $actorUserId
    ): bool {
        $sightingKey = hash('sha256', implode('|', [
            (string) $organizationId,
            (string) $iocId,
            (string) ($caseId ?? 'null'),
            (string) ($artifactId ?? 'null'),
            $sourceModule,
            $fieldContext,
            (string) ($lineReference ?? 'null'),
            $normalizedValue,
        ]));

        $affected = $this->db->execute(
            'INSERT IGNORE INTO ioc_sightings (
                sighting_key, organization_id, ioc_id, case_id, artifact_id,
                source_module, original_value, field_context, line_reference,
                observed_at, recorded_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $sightingKey,
                $organizationId,
                $iocId,
                $caseId,
                $artifactId,
                $sourceModule,
                $originalValue,
                mb_substr($fieldContext, 0, 255),
                $lineReference,
                $observedAtUtc,
                $actorUserId,
                gmdate('Y-m-d H:i:s'),
            ]
        );
        return $affected > 0;
    }

    /** @return array<string, mixed>|null */
    public function findByUidForOrg(string $iocUid, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT i.*, u.full_name AS created_by_name, du.full_name AS disposition_by_name
             FROM iocs i
             LEFT JOIN users u ON u.id = i.created_by
             LEFT JOIN users du ON du.id = i.disposition_by
             WHERE i.ioc_uid = ? AND i.organization_id = ? LIMIT 1',
            [$iocUid, $organizationId]
        );
    }

    /** @return array<string, mixed>|null */
    public function findByTypeAndNormalized(int $organizationId, string $type, string $normalized): ?array
    {
        return $this->db->fetchOne(
            'SELECT * FROM iocs WHERE organization_id = ? AND indicator_type = ? AND normalized_value = ? LIMIT 1',
            [$organizationId, $type, $normalized]
        );
    }

    /** @param array<string, mixed> $filters
     *  @return array{items: list<array<string, mixed>>, total: int}
     */
    public function searchForOrg(int $organizationId, array $filters, int $limit = 30, int $offset = 0): array
    {
        $where = ['i.organization_id = ?'];
        $params = [$organizationId];

        if (!empty($filters['q'])) {
            $where[] = '(i.normalized_value LIKE ? OR i.original_value LIKE ? OR i.source_provider LIKE ?)';
            $term = '%' . (string) $filters['q'] . '%';
            $params[] = $term;
            $params[] = $term;
            $params[] = $term;
        }
        if (!empty($filters['indicator_type'])) {
            $where[] = 'i.indicator_type = ?';
            $params[] = (string) $filters['indicator_type'];
        }
        if (!empty($filters['threat_level'])) {
            $where[] = 'i.threat_level = ?';
            $params[] = (string) $filters['threat_level'];
        }
        if (!empty($filters['tlp'])) {
            $where[] = 'i.tlp = ?';
            $params[] = (string) $filters['tlp'];
        }
        if (!empty($filters['disposition'])) {
            $where[] = 'i.disposition = ?';
            $params[] = (string) $filters['disposition'];
        }
        if (isset($filters['confidence_min']) && $filters['confidence_min'] !== '') {
            $where[] = 'i.confidence >= ?';
            $params[] = (int) $filters['confidence_min'];
        }
        if (!empty($filters['tag'])) {
            $where[] = 'JSON_CONTAINS(i.tags_json, ?)';
            $params[] = json_encode((string) $filters['tag']);
        }
        if (!empty($filters['case_id'])) {
            $where[] = 'EXISTS (SELECT 1 FROM ioc_sightings s WHERE s.ioc_id = i.id AND s.organization_id = i.organization_id AND s.case_id = ?)';
            $params[] = (int) $filters['case_id'];
        }
        if (!empty($filters['exclude_tlp_red'])) {
            $where[] = "i.tlp != 'TLP:RED'";
        }

        $whereSql = implode(' AND ', $where);
        $countRow = $this->db->fetchOne("SELECT COUNT(*) AS cnt FROM iocs i WHERE {$whereSql}", $params);
        $total = (int) ($countRow['cnt'] ?? 0);

        $sql = "SELECT i.*,
                       (SELECT COUNT(*) FROM ioc_sightings s WHERE s.ioc_id = i.id AND s.organization_id = i.organization_id) AS sighting_count,
                       (SELECT COUNT(DISTINCT s.case_id) FROM ioc_sightings s WHERE s.ioc_id = i.id AND s.organization_id = i.organization_id AND s.case_id IS NOT NULL) AS case_count
                FROM iocs i
                WHERE {$whereSql}
                ORDER BY i.last_seen_at DESC, i.id DESC
                LIMIT ? OFFSET ?";
        $items = $this->db->fetchAll($sql, array_merge($params, [$limit, $offset]));

        return ['items' => $items, 'total' => $total];
    }

    /** @return list<array<string, mixed>> */
    public function listSightingsForIoc(int $iocId, int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT s.*, c.case_key, c.title AS case_title, a.artifact_uid, a.original_filename, u.full_name AS recorded_by_name
             FROM ioc_sightings s
             LEFT JOIN cases c ON c.id = s.case_id AND c.organization_id = s.organization_id
             LEFT JOIN artifacts a ON a.id = s.artifact_id AND a.organization_id = s.organization_id
             LEFT JOIN users u ON u.id = s.recorded_by
             WHERE s.ioc_id = ? AND s.organization_id = ?
             ORDER BY s.observed_at DESC, s.id DESC',
            [$iocId, $organizationId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listForCase(int $caseId, int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT i.*, s.source_module, s.field_context, s.line_reference, s.observed_at
             FROM ioc_sightings s
             INNER JOIN iocs i ON i.id = s.ioc_id AND i.organization_id = s.organization_id
             WHERE s.case_id = ? AND s.organization_id = ?
             ORDER BY s.observed_at DESC, s.id DESC',
            [$caseId, $organizationId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function findHistoricalSightingsExcludingCase(int $organizationId, string $indicatorType, string $normalizedValue, int $excludeCaseId, int $limit = 10): array
    {
        return $this->db->fetchAll(
            'SELECT s.*, c.case_key, a.artifact_uid, a.original_filename
             FROM ioc_sightings s
             INNER JOIN iocs i ON i.id = s.ioc_id AND i.organization_id = s.organization_id
             LEFT JOIN cases c ON c.id = s.case_id AND c.organization_id = s.organization_id
             LEFT JOIN artifacts a ON a.id = s.artifact_id AND a.organization_id = s.organization_id
             WHERE s.organization_id = ?
               AND i.indicator_type = ?
               AND i.normalized_value = ?
               AND (s.case_id IS NULL OR s.case_id != ?)
             ORDER BY s.observed_at DESC
             LIMIT ?',
            [$organizationId, $indicatorType, $normalizedValue, $excludeCaseId, $limit]
        );
    }

    public function updateAssessment(
        int $iocId,
        int $organizationId,
        string $threatLevel,
        int $confidence,
        string $tlp,
        string $disposition,
        string $reason,
        string $notes,
        int $actorUserId
    ): void {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'UPDATE iocs SET
                threat_level = ?, confidence = ?, tlp = ?, disposition = ?,
                disposition_reason = ?, disposition_by = ?, disposition_at = ?,
                analyst_notes = ?, updated_by = ?, updated_at = ?
             WHERE id = ? AND organization_id = ?',
            [
                $threatLevel,
                $confidence,
                $tlp,
                $disposition,
                $reason !== '' ? $reason : null,
                $actorUserId,
                $now,
                $notes !== '' ? $notes : null,
                $actorUserId,
                $now,
                $iocId,
                $organizationId,
            ]
        );
    }

    public function recordImportBatch(
        string $batchUid,
        int $organizationId,
        string $format,
        int $totalRows,
        int $importedCount,
        int $updatedCount,
        int $rejectedCount,
        int $actorUserId
    ): void {
        $this->db->execute(
            'INSERT INTO ioc_import_batches (batch_uid, organization_id, format, total_rows, imported_count, updated_count, rejected_count, imported_by, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$batchUid, $organizationId, $format, $totalRows, $importedCount, $updatedCount, $rejectedCount, $actorUserId, gmdate('Y-m-d H:i:s')]
        );
    }

    public function countActiveForOrg(int $organizationId): int
    {
        $row = $this->db->fetchOne(
            "SELECT COUNT(*) AS cnt FROM iocs WHERE organization_id = ? AND disposition = 'active'",
            [$organizationId]
        );
        return (int) ($row['cnt'] ?? 0);
    }
}
