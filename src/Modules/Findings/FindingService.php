<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Findings;

use ThreatSuite\Contracts\FindingDto;
use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

/**
 * Shared Unified Findings persistence and versioned analyst disposition service.
 * Keeps severity, confidence, provenance, and disposition strictly separate.
 */
final class FindingService
{
    public const DISPOSITIONS = ['unreviewed', 'relevant', 'expected_benign', 'false_positive', 'needs_review'];

    public function __construct(
        private readonly Database $db,
        private readonly RbacService $rbac,
        private readonly AuditService $audit
    ) {
    }

    public function record(FindingDto $dto): string
    {
        $uid = AuditService::uuidV4();
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'INSERT INTO platform_findings (
                finding_uid, organization_id, case_id, artifact_id, analysis_run_id,
                source_module, source_kind, finding_type, title, summary,
                severity, confidence, rule_id, rule_version, evidence_ref_json,
                observed_value, normalized_value, limitations, details_json,
                status, current_disposition, observed_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \'unreviewed\', ?, ?, ?)',
            [
                $uid,
                $dto->organizationId,
                $dto->caseId,
                $dto->artifactId,
                $dto->analysisRunId,
                $dto->sourceModule,
                $dto->sourceKind,
                $dto->findingType,
                mb_substr($dto->title, 0, 255),
                $dto->summary,
                in_array($dto->severity, ['informational', 'low', 'medium', 'high', 'critical'], true) ? $dto->severity : 'informational',
                $dto->confidence !== null ? max(0, min(100, $dto->confidence)) : null,
                $dto->ruleId,
                $dto->ruleVersion,
                $dto->evidenceReference !== null ? json_encode($dto->evidenceReference->toArray(), JSON_UNESCAPED_SLASHES) : null,
                $dto->observedValue !== null ? mb_substr($dto->observedValue, 0, 1024) : null,
                $dto->normalizedValue !== null ? mb_substr($dto->normalizedValue, 0, 768) : null,
                $dto->limitations !== null ? mb_substr($dto->limitations, 0, 500) : null,
                json_encode($dto->details, JSON_UNESCAPED_SLASHES),
                in_array($dto->status, ['open', 'acknowledged', 'resolved', 'suppressed'], true) ? $dto->status : 'open',
                $dto->observedAtUtc,
                $now,
                $now,
            ]
        );
        return $uid;
    }

    /** @param array<string, mixed> $filters
     *  @return list<array<string, mixed>>
     */
    public function search(int $organizationId, array $filters = [], int $limit = 100): array
    {
        $where = ['f.organization_id = ?'];
        $params = [$organizationId];

        if (!empty($filters['case_id'])) {
            $where[] = 'f.case_id = ?';
            $params[] = (int) $filters['case_id'];
        }
        if (!empty($filters['source_module'])) {
            $where[] = 'f.source_module = ?';
            $params[] = (string) $filters['source_module'];
        }
        if (!empty($filters['source_kind'])) {
            $where[] = 'f.source_kind = ?';
            $params[] = (string) $filters['source_kind'];
        }
        if (!empty($filters['severity'])) {
            $where[] = 'f.severity = ?';
            $params[] = (string) $filters['severity'];
        }
        if (!empty($filters['disposition'])) {
            $where[] = 'f.current_disposition = ?';
            $params[] = (string) $filters['disposition'];
        }
        if (!empty($filters['q'])) {
            $where[] = '(f.title LIKE ? OR f.finding_type LIKE ? OR f.normalized_value LIKE ?)';
            $like = '%' . (string) $filters['q'] . '%';
            $params[] = $like;
            $params[] = $like;
            $params[] = $like;
        }

        $params[] = max(1, min(200, $limit));
        $sql = 'SELECT f.*, c.case_key, c.title AS case_title
                FROM platform_findings f
                LEFT JOIN cases c ON c.id = f.case_id AND c.organization_id = f.organization_id
                WHERE ' . implode(' AND ', $where) . '
                ORDER BY f.created_at DESC, f.id DESC
                LIMIT ?';
        return $this->db->fetchAll($sql, $params);
    }

    /** @return array<string, mixed>|null */
    public function findByUid(int $organizationId, string $findingUid): ?array
    {
        return $this->db->fetchOne(
            'SELECT f.*, c.case_key, c.title AS case_title
             FROM platform_findings f
             LEFT JOIN cases c ON c.id = f.case_id AND c.organization_id = f.organization_id
             WHERE f.organization_id = ? AND f.finding_uid = ? LIMIT 1',
            [$organizationId, $findingUid]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listDispositions(int $organizationId, int $findingId): array
    {
        return $this->db->fetchAll(
            'SELECT d.*, u.full_name AS actor_name
             FROM finding_dispositions d
             LEFT JOIN users u ON u.id = d.actor_user_id
             WHERE d.organization_id = ? AND d.finding_id = ?
             ORDER BY d.decided_at DESC',
            [$organizationId, $findingId]
        );
    }

    public function updateDisposition(AuthContext $ctx, string $findingUid, string $newDisposition, string $reason, Request $request): void
    {
        $orgId = (int) $ctx->organizationId;
        $finding = $this->findByUid($orgId, $findingUid);
        if ($finding === null) {
            throw new NotFoundException('Finding not found.');
        }

        $this->rbac->requirePermission($ctx, 'cases.update', $request, 'finding', $findingUid, $finding['case_id'] !== null ? (int) $finding['case_id'] : null);

        if (!in_array($newDisposition, self::DISPOSITIONS, true)) {
            throw new ValidationException('Invalid finding disposition.');
        }
        $cleanReason = trim($reason);
        if (strlen($cleanReason) < 3) {
            throw new ValidationException('Provide a brief rationale (at least 3 characters) for the disposition change.');
        }

        $now = gmdate('Y-m-d H:i:s');
        $prev = (string) $finding['current_disposition'];

        $this->db->transaction(function () use ($orgId, $finding, $prev, $newDisposition, $cleanReason, $ctx, $now): void {
            $this->db->execute(
                'INSERT INTO finding_dispositions (
                    disposition_uid, organization_id, finding_id, previous_disposition, new_disposition, reason, actor_user_id, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                [AuditService::uuidV4(), $orgId, (int) $finding['id'], $prev, $newDisposition, mb_substr($cleanReason, 0, 500), $ctx->userId, $now]
            );
            $this->db->execute(
                'UPDATE platform_findings SET current_disposition = ?, updated_at = ? WHERE id = ? AND organization_id = ?',
                [$newDisposition, $now, (int) $finding['id'], $orgId]
            );
        });

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'findings',
            'finding.disposition_updated',
            'success',
            $request,
            'finding',
            $findingUid,
            $finding['case_id'] !== null ? (int) $finding['case_id'] : null,
            null,
            ['from' => $prev, 'to' => $newDisposition, 'reason' => mb_substr($cleanReason, 0, 200)],
            null,
            $ctx->sessionRef
        );
    }
}
