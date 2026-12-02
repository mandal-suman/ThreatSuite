<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Evidence;

use ThreatSuite\Core\Database;

class EvidenceRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, mixed> $data */
    public function createArtifact(array $data): int
    {
        $this->db->execute(
            'INSERT INTO artifacts (
                artifact_uid, organization_id, case_id, origin_module, artifact_type,
                original_filename, storage_key, file_size, mime_type_detected, sha256_hash,
                is_duplicate_content, duplicate_of_artifact_id, uploaded_by, ingested_at,
                parser_status, integrity_status, last_verified_at, legal_hold, retention_expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $data['artifact_uid'],
                $data['organization_id'],
                $data['case_id'],
                $data['origin_module'],
                $data['artifact_type'],
                $data['original_filename'],
                $data['storage_key'],
                $data['file_size'],
                $data['mime_type_detected'],
                $data['sha256_hash'],
                $data['is_duplicate_content'] ? 1 : 0,
                $data['duplicate_of_artifact_id'],
                $data['uploaded_by'],
                $data['ingested_at'],
                $data['parser_status'] ?? 'not_applicable',
                'verified',
                $data['ingested_at'],
                0,
                $data['retention_expires_at'],
            ]
        );
        return (int) $this->db->lastInsertId();
    }

    /** @return array<string, mixed>|null */
    public function findByIdForOrg(int $artifactId, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT a.*, u.full_name AS uploader_name, c.case_key
             FROM artifacts a
             INNER JOIN users u ON u.id = a.uploaded_by
             INNER JOIN cases c ON c.id = a.case_id AND c.organization_id = a.organization_id
             WHERE a.id = ? AND a.organization_id = ? AND a.deleted_at IS NULL
             LIMIT 1',
            [$artifactId, $organizationId]
        );
    }

    /** @return array<string, mixed>|null */
    public function findByUidForOrg(string $artifactUid, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT a.*, u.full_name AS uploader_name, c.case_key
             FROM artifacts a
             INNER JOIN users u ON u.id = a.uploaded_by
             INNER JOIN cases c ON c.id = a.case_id AND c.organization_id = a.organization_id
             WHERE a.artifact_uid = ? AND a.organization_id = ? AND a.deleted_at IS NULL
             LIMIT 1',
            [$artifactUid, $organizationId]
        );
    }

    /** @return array<string, mixed>|null */
    public function findFirstBySha256ForOrg(string $sha256, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT id, artifact_uid, case_id FROM artifacts
             WHERE organization_id = ? AND sha256_hash = ? AND deleted_at IS NULL
             ORDER BY id ASC LIMIT 1',
            [$organizationId, $sha256]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listForCase(int $caseId, int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT a.*, u.full_name AS uploader_name
             FROM artifacts a
             INNER JOIN users u ON u.id = a.uploaded_by
             WHERE a.case_id = ? AND a.organization_id = ? AND a.deleted_at IS NULL
             ORDER BY a.ingested_at DESC, a.id DESC',
            [$caseId, $organizationId]
        );
    }

    public function updateIntegrity(int $artifactId, int $organizationId, string $status): void
    {
        $this->db->execute(
            'UPDATE artifacts SET integrity_status = ?, last_verified_at = ? WHERE id = ? AND organization_id = ?',
            [$status, gmdate('Y-m-d H:i:s'), $artifactId, $organizationId]
        );
    }

    public function setLegalHold(int $artifactId, int $organizationId, bool $hold): void
    {
        $this->db->execute(
            'UPDATE artifacts SET legal_hold = ? WHERE id = ? AND organization_id = ?',
            [$hold ? 1 : 0, $artifactId, $organizationId]
        );
    }

    /** @param array<string, mixed>|null $details */
    public function recordCustodyEvent(
        int $organizationId,
        int $artifactId,
        int $caseId,
        ?int $actorUserId,
        string $eventType,
        string $sha256,
        ?array $details = null
    ): void {
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s.u');
        $json = $details !== null ? json_encode($details, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) : null;
        $this->db->execute(
            'INSERT INTO evidence_custody_events (organization_id, artifact_id, case_id, actor_user_id, event_type, sha256_at_event, details_json, occurred_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            [$organizationId, $artifactId, $caseId, $actorUserId, $eventType, $sha256, $json, $now]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listCustodyEvents(int $artifactId, int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT e.*, u.full_name AS actor_name
             FROM evidence_custody_events e
             LEFT JOIN users u ON u.id = e.actor_user_id
             WHERE e.artifact_id = ? AND e.organization_id = ?
             ORDER BY e.occurred_at DESC, e.id DESC',
            [$artifactId, $organizationId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listRecentEmailCandidatesForOrg(int $organizationId, int $limit = 30): array
    {
        return $this->db->fetchAll(
            "SELECT a.artifact_uid, a.original_filename, a.file_size, a.ingested_at, a.case_id, c.case_key
             FROM artifacts a
             INNER JOIN cases c ON c.id = a.case_id AND c.organization_id = a.organization_id
             WHERE a.organization_id = ? AND a.deleted_at IS NULL
               AND (a.original_filename LIKE '%.eml' OR a.original_filename LIKE '%.txt' OR a.mime_type_detected = 'message/rfc822')
             ORDER BY a.ingested_at DESC, a.id DESC
             LIMIT ?",
            [$organizationId, $limit]
        );
    }
}
