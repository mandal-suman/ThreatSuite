<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Findings;

use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Audit\AuditService;

/**
 * Tracks versioned module execution runs (queued -> running -> succeeded | partial | failed | cancelled).
 * Re-analysis always creates a new run without mutating prior runs.
 */
final class AnalysisRunService
{
    public function __construct(
        private readonly Database $db,
        private readonly ?AuditService $audit = null
    ) {
    }

    public function startRun(
        int $organizationId,
        ?int $caseId,
        ?int $artifactId,
        string $moduleKey,
        string $parserVersion,
        ?string $rulePackVersion = null,
        ?int $requestedBy = null,
        string $actorType = 'user',
        ?string $requestId = null
    ): array {
        $uid = AuditService::uuidV4();
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            "INSERT INTO analysis_runs (
                run_uid, organization_id, case_id, artifact_id, module_key, parser_version,
                rule_pack_version, status, requested_by, actor_type, request_id, started_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, ?)",
            [
                $uid, $organizationId, $caseId, $artifactId, $moduleKey,
                $parserVersion, $rulePackVersion, $requestedBy, $actorType,
                $requestId !== null ? substr($requestId, 0, 32) : null,
                $now, $now,
            ]
        );
        return ['id' => (int) $this->db->lastInsertId(), 'run_uid' => $uid];
    }

    public function completeRun(
        int $runId,
        string $status,
        int $itemsTotal = 0,
        int $itemsParsed = 0,
        int $itemsSkipped = 0,
        ?int $durationMs = null,
        ?string $safeErrorCode = null
    ): void {
        $allowed = ['succeeded', 'partial', 'failed', 'cancelled'];
        $finalStatus = in_array($status, $allowed, true) ? $status : 'failed';
        $this->db->execute(
            'UPDATE analysis_runs
             SET status = ?, items_total = ?, items_parsed = ?, items_skipped = ?,
                 duration_ms = ?, safe_error_code = ?, completed_at = ?
             WHERE id = ?',
            [$finalStatus, max(0, $itemsTotal), max(0, $itemsParsed), max(0, $itemsSkipped), $durationMs, $safeErrorCode, gmdate('Y-m-d H:i:s'), $runId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listForCase(int $organizationId, int $caseId, int $limit = 50): array
    {
        return $this->db->fetchAll(
            'SELECT r.*, u.full_name AS requested_by_name
             FROM analysis_runs r
             LEFT JOIN users u ON u.id = r.requested_by
             WHERE r.organization_id = ? AND r.case_id = ?
             ORDER BY r.created_at DESC LIMIT ?',
            [$organizationId, $caseId, max(1, min(200, $limit))]
        );
    }
}
