<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Relationships;

use ThreatSuite\Contracts\RelationshipDto;
use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Audit\AuditService;

/**
 * Evidence-backed tenant-scoped relationship explorer service.
 * Enforces one-hop bounded expansion and idempotent edge storage.
 * A shared indicator edge is a relationship, NOT proof of common attribution.
 */
final class RelationshipService
{
    public function __construct(private readonly Database $db)
    {
    }

    public function link(RelationshipDto $edge): string
    {
        $edgeHash = hash('sha256', implode('|', [
            $edge->organizationId,
            $edge->sourceType,
            $edge->sourceId,
            $edge->relationshipType,
            $edge->targetType,
            $edge->targetId,
        ]));

        $existing = $this->db->fetchOne(
            'SELECT relationship_uid FROM platform_relationships WHERE organization_id = ? AND edge_hash = ? LIMIT 1',
            [$edge->organizationId, $edgeHash]
        );
        if ($existing !== null) {
            return (string) $existing['relationship_uid'];
        }

        $uid = AuditService::uuidV4();
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'INSERT INTO platform_relationships (
                relationship_uid, organization_id, case_id, edge_hash, source_type, source_id,
                target_type, target_id, relationship_type, origin_module, explanation,
                artifact_id, finding_uid, rule_id, rule_version, limitations, observed_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $uid,
                $edge->organizationId,
                $edge->caseId,
                $edgeHash,
                mb_substr($edge->sourceType, 0, 48),
                mb_substr($edge->sourceId, 0, 191),
                mb_substr($edge->targetType, 0, 48),
                mb_substr($edge->targetId, 0, 191),
                $edge->relationshipType,
                mb_substr($edge->originModule, 0, 64),
                mb_substr($edge->explanation, 0, 500),
                $edge->artifactId,
                $edge->findingUid,
                $edge->ruleId,
                $edge->ruleVersion,
                $edge->limitations !== null ? mb_substr($edge->limitations, 0, 500) : 'Shared indicator does not imply common campaign attribution.',
                $edge->observedAtUtc,
                $now,
            ]
        );
        return $uid;
    }

    /**
     * Bounded one-hop expansion strictly inside tenant scope.
     *
     * @return array{edges: list<array<string, mixed>>, nodes: list<array<string, string>>}
     */
    public function expandOneHop(int $organizationId, ?string $entityType = null, ?string $entityId = null, ?int $caseId = null, int $limit = 100): array
    {
        $where = ['organization_id = ?'];
        $params = [$organizationId];

        if ($caseId !== null) {
            $where[] = 'case_id = ?';
            $params[] = $caseId;
        }
        if ($entityType !== null && $entityType !== '' && $entityId !== null && $entityId !== '') {
            $where[] = '((source_type = ? AND source_id = ?) OR (target_type = ? AND target_id = ?))';
            $params[] = $entityType;
            $params[] = $entityId;
            $params[] = $entityType;
            $params[] = $entityId;
        }

        $params[] = max(1, min(200, $limit));
        $edges = $this->db->fetchAll(
            'SELECT * FROM platform_relationships WHERE ' . implode(' AND ', $where) . ' ORDER BY created_at DESC LIMIT ?',
            $params
        );

        $nodes = [];
        foreach ($edges as $e) {
            $sk = $e['source_type'] . ':' . $e['source_id'];
            $tk = $e['target_type'] . ':' . $e['target_id'];
            $nodes[$sk] = ['key' => $sk, 'type' => (string) $e['source_type'], 'id' => (string) $e['source_id']];
            $nodes[$tk] = ['key' => $tk, 'type' => (string) $e['target_type'], 'id' => (string) $e['target_id']];
        }

        return ['edges' => $edges, 'nodes' => array_values($nodes)];
    }
}
