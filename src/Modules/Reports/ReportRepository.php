<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Reports;

use ThreatSuite\Core\Database;

class ReportRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    public function nextVersionForCase(int $caseId, int $organizationId): int
    {
        $row = $this->db->fetchOne(
            'SELECT MAX(version_number) AS max_ver FROM report_snapshots WHERE case_id = ? AND organization_id = ?',
            [$caseId, $organizationId]
        );
        return ((int) ($row['max_ver'] ?? 0)) + 1;
    }

    /** @param array<string, mixed> $data */
    public function saveSnapshot(array $data): int
    {
        $this->db->execute(
            'INSERT INTO report_snapshots (
                report_uid, organization_id, case_id, version_number, schema_version, title,
                redaction_profile_json, snapshot_json, rendered_html, snapshot_sha256, approval_status, sha256_hash,
                analyst_conclusion, case_updated_at_snapshot, generated_by, generated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \'draft\', ?, ?, ?, ?, ?)',
            [
                $data['report_uid'],
                $data['organization_id'],
                $data['case_id'],
                $data['version_number'],
                $data['schema_version'] ?? '2.0',
                $data['title'],
                json_encode($data['redaction_profile'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                $data['snapshot_json'],
                $data['rendered_html'],
                $data['sha256_hash'],
                $data['sha256_hash'],
                $data['analyst_conclusion'],
                $data['case_updated_at_snapshot'],
                $data['generated_by'],
                $data['generated_at'],
            ]
        );
        return (int) $this->db->lastInsertId();
    }

    public function recordApproval(int $organizationId, int $snapshotId, string $decision, ?string $comment, int $actorUserId, string $approvalUid): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->transaction(function (Database $db) use ($organizationId, $snapshotId, $decision, $comment, $actorUserId, $approvalUid, $now): void {
            $db->execute(
                'INSERT INTO report_approvals (
                    approval_uid, organization_id, report_snapshot_id, decision, comment, actor_user_id, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)',
                [$approvalUid, $organizationId, $snapshotId, $decision, $comment !== null ? mb_substr($comment, 0, 500) : null, $actorUserId, $now]
            );
            $db->execute(
                'UPDATE report_snapshots SET approval_status = ? WHERE id = ? AND organization_id = ?',
                [$decision, $snapshotId, $organizationId]
            );
        });
    }

    /** @return list<array<string, mixed>> */
    public function listApprovals(int $organizationId, int $snapshotId): array
    {
        return $this->db->fetchAll(
            'SELECT a.*, u.full_name AS actor_name
             FROM report_approvals a
             LEFT JOIN users u ON u.id = a.actor_user_id
             WHERE a.organization_id = ? AND a.report_snapshot_id = ?
             ORDER BY a.decided_at DESC',
            [$organizationId, $snapshotId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listForOrg(int $organizationId, int $limit = 40): array
    {
        return $this->db->fetchAll(
            'SELECT r.id, r.report_uid, r.case_id, r.version_number, r.title, r.redaction_profile_json,
                    r.sha256_hash, r.case_updated_at_snapshot, r.generated_at,
                    c.case_key, c.updated_at AS case_current_updated_at, u.full_name AS generated_by_name
             FROM report_snapshots r
             INNER JOIN cases c ON c.id = r.case_id AND c.organization_id = r.organization_id
             LEFT JOIN users u ON u.id = r.generated_by
             WHERE r.organization_id = ?
             ORDER BY r.generated_at DESC, r.id DESC
             LIMIT ?',
            [$organizationId, $limit]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listForCase(int $caseId, int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT r.id, r.report_uid, r.version_number, r.title, r.redaction_profile_json,
                    r.sha256_hash, r.case_updated_at_snapshot, r.generated_at, u.full_name AS generated_by_name
             FROM report_snapshots r
             LEFT JOIN users u ON u.id = r.generated_by
             WHERE r.case_id = ? AND r.organization_id = ?
             ORDER BY r.version_number DESC',
            [$caseId, $organizationId]
        );
    }

    /** @return array<string, mixed>|null */
    public function findByUidForOrg(string $uid, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT r.*, c.case_key, c.updated_at AS case_current_updated_at, u.full_name AS generated_by_name
             FROM report_snapshots r
             INNER JOIN cases c ON c.id = r.case_id AND c.organization_id = r.organization_id
             LEFT JOIN users u ON u.id = r.generated_by
             WHERE r.report_uid = ? AND r.organization_id = ? LIMIT 1',
            [$uid, $organizationId]
        );
    }
}
