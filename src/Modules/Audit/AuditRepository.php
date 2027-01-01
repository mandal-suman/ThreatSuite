<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Audit;

use ThreatSuite\Core\Database;

class AuditRepository
{
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    public function __construct(private readonly Database $db)
    {
    }

    /** @param array<string, mixed> $event */
    public function append(array $event): int
    {
        $orgId = $event['organization_id'] !== null ? (int) $event['organization_id'] : null;
        $lockName = 'ts_audit_' . ($orgId !== null ? 'org_' . $orgId : 'platform');
        $lockAcquired = false;

        try {
            $lockRow = $this->db->fetchOne('SELECT GET_LOCK(?, 5) AS acquired', [$lockName]);
            $lockAcquired = ((int) ($lockRow['acquired'] ?? 0)) === 1;

            return $this->db->transaction(function (Database $db) use ($event, $orgId): int {
                if ($orgId !== null) {
                    $prevRow = $db->fetchOne(
                        'SELECT event_hash FROM audit_logs WHERE organization_id = ? ORDER BY id DESC LIMIT 1 FOR UPDATE',
                        [$orgId]
                    );
                } else {
                    $prevRow = $db->fetchOne(
                        'SELECT event_hash FROM audit_logs WHERE organization_id IS NULL ORDER BY id DESC LIMIT 1 FOR UPDATE'
                    );
                }
                $prevHash = is_array($prevRow) ? (string) $prevRow['event_hash'] : self::GENESIS_HASH;

                $changeJson = $event['change_summary'] !== null
                    ? json_encode($event['change_summary'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)
                    : null;

                $eventHash = self::computeEventHash(
                    $prevHash,
                    (string) $event['audit_event_uid'],
                    $orgId,
                    $event['actor_user_id'] !== null ? (int) $event['actor_user_id'] : null,
                    (string) $event['action'],
                    (string) $event['occurred_at'],
                    (string) $event['result'],
                    $changeJson
                );

                $db->execute(
                    'INSERT INTO audit_logs (
                        audit_event_uid, organization_id, actor_user_id, actor_type, actor_role_snapshot,
                        event_type, action, entity_type, entity_id, case_id, artifact_id,
                        occurred_at, source_ip, user_agent, session_ref, request_id,
                        result, change_summary, reason_code, prev_hash, event_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    [
                        $event['audit_event_uid'],
                        $orgId,
                        $event['actor_user_id'],
                        $event['actor_type'],
                        $event['actor_role_snapshot'],
                        $event['event_type'],
                        $event['action'],
                        $event['entity_type'],
                        $event['entity_id'],
                        $event['case_id'],
                        $event['artifact_id'],
                        $event['occurred_at'],
                        $event['source_ip'],
                        $event['user_agent'],
                        $event['session_ref'],
                        $event['request_id'],
                        $event['result'],
                        $changeJson,
                        $event['reason_code'],
                        $prevHash,
                        $eventHash,
                    ]
                );

                return (int) $db->lastInsertId();
            });
        } finally {
            if ($lockAcquired) {
                $this->db->fetchOne('SELECT RELEASE_LOCK(?)', [$lockName]);
            }
        }
    }

    public static function computeEventHash(
        string $prevHash,
        string $eventUid,
        ?int $organizationId,
        ?int $actorUserId,
        string $action,
        string $occurredAt,
        string $result,
        ?string $changeJson
    ): string {
        $canonical = implode('|', [
            $prevHash,
            $eventUid,
            (string) ($organizationId ?? 'null'),
            (string) ($actorUserId ?? 'null'),
            $action,
            $occurredAt,
            $result,
            $changeJson ?? '',
        ]);
        return hash('sha256', $canonical);
    }

    /** @param array<string, mixed> $filters
     *  @return array{items: list<array<string, mixed>>, total: int}
     */
    public function searchForOrganization(int $organizationId, array $filters, int $limit = 50, int $offset = 0): array
    {
        $where = ['a.organization_id = ?'];
        $params = [$organizationId];

        if (!empty($filters['actor_user_id'])) {
            $where[] = 'a.actor_user_id = ?';
            $params[] = (int) $filters['actor_user_id'];
        }
        if (!empty($filters['event_type'])) {
            $where[] = 'a.event_type = ?';
            $params[] = (string) $filters['event_type'];
        }
        if (!empty($filters['action'])) {
            $where[] = 'a.action LIKE ?';
            $params[] = '%' . (string) $filters['action'] . '%';
        }
        if (!empty($filters['result'])) {
            $where[] = 'a.result = ?';
            $params[] = (string) $filters['result'];
        }
        if (!empty($filters['case_id'])) {
            $where[] = 'a.case_id = ?';
            $params[] = (int) $filters['case_id'];
        }
        if (!empty($filters['source_ip'])) {
            $where[] = 'a.source_ip = ?';
            $params[] = (string) $filters['source_ip'];
        }
        if (!empty($filters['date_from'])) {
            $where[] = 'a.occurred_at >= ?';
            $params[] = (string) $filters['date_from'] . ' 00:00:00.000000';
        }
        if (!empty($filters['date_to'])) {
            $where[] = 'a.occurred_at <= ?';
            $params[] = (string) $filters['date_to'] . ' 23:59:59.999999';
        }
        if (!empty($filters['q'])) {
            $where[] = '(a.action LIKE ? OR a.entity_id LIKE ? OR a.request_id LIKE ? OR u.full_name LIKE ?)';
            $term = '%' . (string) $filters['q'] . '%';
            $params[] = $term;
            $params[] = $term;
            $params[] = $term;
            $params[] = $term;
        }

        $whereSql = implode(' AND ', $where);

        $countRow = $this->db->fetchOne(
            "SELECT COUNT(*) AS cnt FROM audit_logs a LEFT JOIN users u ON u.id = a.actor_user_id WHERE {$whereSql}",
            $params
        );
        $total = (int) ($countRow['cnt'] ?? 0);

        $sql = "SELECT a.*, u.full_name AS actor_name, u.email AS actor_email
                FROM audit_logs a
                LEFT JOIN users u ON u.id = a.actor_user_id
                WHERE {$whereSql}
                ORDER BY a.occurred_at DESC, a.id DESC
                LIMIT ? OFFSET ?";
        $queryParams = array_merge($params, [$limit, $offset]);
        $items = $this->db->fetchAll($sql, $queryParams);

        return ['items' => $items, 'total' => $total];
    }

    /** @return list<array<string, mixed>> */
    public function listRecentForUser(int $organizationId, int $userId, int $limit = 30): array
    {
        return $this->db->fetchAll(
            'SELECT a.*, u.full_name AS actor_name
             FROM audit_logs a
             LEFT JOIN users u ON u.id = a.actor_user_id
             WHERE a.organization_id = ? AND a.actor_user_id = ?
             ORDER BY a.occurred_at DESC, a.id DESC
             LIMIT ?',
            [$organizationId, $userId, $limit]
        );
    }

    /** @return array<string, mixed>|null */
    public function findByUidForOrganization(string $uid, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT a.*, u.full_name AS actor_name, u.email AS actor_email
             FROM audit_logs a
             LEFT JOIN users u ON u.id = a.actor_user_id
             WHERE a.audit_event_uid = ? AND a.organization_id = ?
             LIMIT 1',
            [$uid, $organizationId]
        );
    }
}
