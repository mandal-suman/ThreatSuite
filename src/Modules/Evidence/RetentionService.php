<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Evidence;

use ThreatSuite\Core\Database;

/**
 * Dry-run retention policy preview respecting legal holds.
 * Legal hold ALWAYS overrides ordinary expiry.
 */
final class RetentionService
{
    public function __construct(private readonly Database $db)
    {
    }

    /** @return array{retention_days: int, cutoff_utc: string, eligible_count: int, protected_by_hold_count: int, eligible: list<array<string, mixed>>} */
    public function previewExpiry(int $organizationId, int $retentionDays, int $limit = 100): array
    {
        $days = max(1, min(3650, $retentionDays));
        $cutoff = gmdate('Y-m-d H:i:s', time() - ($days * 86400));

        $eligible = $this->db->fetchAll(
            'SELECT id, artifact_uid, case_id, original_filename, size_bytes, ingested_at
             FROM artifacts
             WHERE organization_id = ? AND deleted_at IS NULL AND legal_hold = 0 AND ingested_at < ?
             ORDER BY ingested_at ASC LIMIT ?',
            [$organizationId, $cutoff, max(1, min(500, $limit))]
        );

        $held = $this->db->fetchOne(
            'SELECT COUNT(*) AS cnt FROM artifacts
             WHERE organization_id = ? AND deleted_at IS NULL AND legal_hold = 1 AND ingested_at < ?',
            [$organizationId, $cutoff]
        );

        return [
            'retention_days' => $days,
            'cutoff_utc' => $cutoff,
            'eligible_count' => count($eligible),
            'protected_by_hold_count' => (int) ($held['cnt'] ?? 0),
            'eligible' => $eligible,
        ];
    }
}
