<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Cases;

use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Rbac\AuthContext;

class CaseRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    public function generateNextCaseKey(int $organizationId): string
    {
        $year = gmdate('Y');
        $prefix = "TS-{$year}-";
        $row = $this->db->fetchOne(
            'SELECT case_key FROM cases WHERE organization_id = ? AND case_key LIKE ? ORDER BY id DESC LIMIT 1 FOR UPDATE',
            [$organizationId, $prefix . '%']
        );
        $nextNum = 1;
        if ($row !== null && preg_match('/^TS-\d{4}-(\d+)$/', (string) $row['case_key'], $m) === 1) {
            $nextNum = ((int) $m[1]) + 1;
        }
        return $prefix . str_pad((string) $nextNum, 4, '0', STR_PAD_LEFT);
    }

    /** @param array<string, mixed> $data */
    public function create(array $data): int
    {
        return $this->db->transaction(function (Database $db) use ($data): int {
            $orgId = (int) $data['organization_id'];
            $caseKey = $this->generateNextCaseKey($orgId);
            $now = gmdate('Y-m-d H:i:s');

            $db->execute(
                'INSERT INTO cases (
                    organization_id, case_key, title, summary, category, severity, status, access_policy,
                    lead_analyst_id, created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $orgId,
                    $caseKey,
                    $data['title'],
                    $data['summary'],
                    $data['category'],
                    $data['severity'],
                    $data['status'] ?? 'open',
                    $data['access_policy'] ?? 'organization',
                    $data['lead_analyst_id'],
                    $data['created_by'],
                    $now,
                    $now,
                ]
            );
            $caseId = (int) $db->lastInsertId();

            if (!empty($data['lead_analyst_id'])) {
                $db->execute(
                    'INSERT IGNORE INTO case_members (organization_id, case_id, user_id, access_level, added_by, added_at)
                     VALUES (?, ?, ?, ?, ?, ?)',
                    [$orgId, $caseId, (int) $data['lead_analyst_id'], 'lead', (int) $data['created_by'], $now]
                );
            }

            return $caseId;
        });
    }

    /** @return array<string, mixed>|null */
    public function findByIdForOrg(int $caseId, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT c.*,
                    lead_user.full_name AS lead_analyst_name,
                    creator.full_name AS creator_name,
                    closer.full_name AS closer_name
             FROM cases c
             LEFT JOIN users lead_user ON lead_user.id = c.lead_analyst_id
             LEFT JOIN users creator ON creator.id = c.created_by
             LEFT JOIN users closer ON closer.id = c.closed_by
             WHERE c.id = ? AND c.organization_id = ?
             LIMIT 1',
            [$caseId, $organizationId]
        );
    }

    /** @return array<string, mixed>|null */
    public function findMember(int $caseId, int $organizationId, int $userId): ?array
    {
        return $this->db->fetchOne(
            'SELECT * FROM case_members WHERE case_id = ? AND organization_id = ? AND user_id = ? LIMIT 1',
            [$caseId, $organizationId, $userId]
        );
    }

    /** @param array<string, mixed> $filters
     *  @return array{items: list<array<string, mixed>>, total: int}
     */
    public function searchForOrg(int $organizationId, AuthContext $ctx, array $filters, int $limit = 25, int $offset = 0): array
    {
        $where = ['c.organization_id = ?'];
        $params = [$organizationId];

        if (!$ctx->hasPermission('cases.read_all')) {
            $where[] = "(c.access_policy = 'organization' OR c.lead_analyst_id = ? OR c.created_by = ? OR EXISTS (
                SELECT 1 FROM case_members cm WHERE cm.case_id = c.id AND cm.organization_id = c.organization_id AND cm.user_id = ?
            ))";
            $params[] = $ctx->userId;
            $params[] = $ctx->userId;
            $params[] = $ctx->userId;
        }

        if (!empty($filters['status'])) {
            $where[] = 'c.status = ?';
            $params[] = (string) $filters['status'];
        }
        if (!empty($filters['severity'])) {
            $where[] = 'c.severity = ?';
            $params[] = (string) $filters['severity'];
        }
        if (!empty($filters['lead_analyst_id'])) {
            $where[] = 'c.lead_analyst_id = ?';
            $params[] = (int) $filters['lead_analyst_id'];
        }
        if (!empty($filters['q'])) {
            $where[] = '(c.case_key LIKE ? OR c.title LIKE ? OR c.summary LIKE ?)';
            $term = '%' . (string) $filters['q'] . '%';
            $params[] = $term;
            $params[] = $term;
            $params[] = $term;
        }
        if (!empty($filters['date_from'])) {
            $where[] = 'c.created_at >= ?';
            $params[] = (string) $filters['date_from'] . ' 00:00:00';
        }
        if (!empty($filters['date_to'])) {
            $where[] = 'c.created_at <= ?';
            $params[] = (string) $filters['date_to'] . ' 23:59:59';
        }

        $whereSql = implode(' AND ', $where);
        $countRow = $this->db->fetchOne("SELECT COUNT(*) AS cnt FROM cases c WHERE {$whereSql}", $params);
        $total = (int) ($countRow['cnt'] ?? 0);

        $sql = "SELECT c.*,
                       lead_user.full_name AS lead_analyst_name,
                       (SELECT COUNT(*) FROM artifacts a WHERE a.case_id = c.id AND a.organization_id = c.organization_id AND a.deleted_at IS NULL) AS artifact_count
                FROM cases c
                LEFT JOIN users lead_user ON lead_user.id = c.lead_analyst_id
                WHERE {$whereSql}
                ORDER BY c.updated_at DESC, c.id DESC
                LIMIT ? OFFSET ?";
        $items = $this->db->fetchAll($sql, array_merge($params, [$limit, $offset]));

        return ['items' => $items, 'total' => $total];
    }

    public function updateStatus(int $caseId, int $organizationId, string $status, ?string $closureSummary = null, ?int $closedBy = null): void
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($status === 'closed') {
            $this->db->execute(
                'UPDATE cases SET status = ?, closure_summary = ?, closed_by = ?, closed_at = ?, updated_at = ? WHERE id = ? AND organization_id = ?',
                [$status, $closureSummary, $closedBy, $now, $now, $caseId, $organizationId]
            );
        } else {
            $this->db->execute(
                'UPDATE cases SET status = ?, updated_at = ? WHERE id = ? AND organization_id = ?',
                [$status, $now, $caseId, $organizationId]
            );
        }
    }

    public function updateSeverity(int $caseId, int $organizationId, string $severity): void
    {
        $this->db->execute(
            'UPDATE cases SET severity = ?, updated_at = ? WHERE id = ? AND organization_id = ?',
            [$severity, gmdate('Y-m-d H:i:s'), $caseId, $organizationId]
        );
    }

    public function updateMetadata(int $caseId, int $organizationId, string $title, string $summary, string $category, string $accessPolicy): void
    {
        $this->db->execute(
            'UPDATE cases SET title = ?, summary = ?, category = ?, access_policy = ?, updated_at = ? WHERE id = ? AND organization_id = ?',
            [$title, $summary, $category, $accessPolicy, gmdate('Y-m-d H:i:s'), $caseId, $organizationId]
        );
    }

    public function assignLead(int $caseId, int $organizationId, ?int $leadAnalystId, int $actorUserId): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'UPDATE cases SET lead_analyst_id = ?, updated_at = ? WHERE id = ? AND organization_id = ?',
            [$leadAnalystId, $now, $caseId, $organizationId]
        );
        if ($leadAnalystId !== null) {
            $this->upsertMember($caseId, $organizationId, $leadAnalystId, 'lead', $actorUserId);
        }
    }

    public function upsertMember(int $caseId, int $organizationId, int $userId, string $accessLevel, int $actorUserId): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $existing = $this->findMember($caseId, $organizationId, $userId);
        if ($existing === null) {
            $this->db->execute(
                'INSERT INTO case_members (organization_id, case_id, user_id, access_level, added_by, added_at) VALUES (?, ?, ?, ?, ?, ?)',
                [$organizationId, $caseId, $userId, $accessLevel, $actorUserId, $now]
            );
        } else {
            $this->db->execute(
                'UPDATE case_members SET access_level = ? WHERE id = ?',
                [$accessLevel, (int) $existing['id']]
            );
        }
    }

    public function removeMember(int $caseId, int $organizationId, int $userId): void
    {
        $this->db->execute(
            'DELETE FROM case_members WHERE case_id = ? AND organization_id = ? AND user_id = ?',
            [$caseId, $organizationId, $userId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listMembers(int $caseId, int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT cm.*, u.full_name, u.email
             FROM case_members cm
             INNER JOIN users u ON u.id = cm.user_id
             WHERE cm.case_id = ? AND cm.organization_id = ?
             ORDER BY cm.access_level ASC, u.full_name ASC',
            [$caseId, $organizationId]
        );
    }

    public function addNote(int $caseId, int $organizationId, int $authorId, string $visibility, string $body): int
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'INSERT INTO case_notes (organization_id, case_id, author_id, visibility, body, version, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, 1, ?, ?)',
            [$organizationId, $caseId, $authorId, $visibility, $body, $now, $now]
        );
        $this->db->execute('UPDATE cases SET updated_at = ? WHERE id = ? AND organization_id = ?', [$now, $caseId, $organizationId]);
        return (int) $this->db->lastInsertId();
    }

    /** @return array<string, mixed>|null */
    public function findNoteForCase(int $noteId, int $caseId, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT * FROM case_notes WHERE id = ? AND case_id = ? AND organization_id = ? LIMIT 1',
            [$noteId, $caseId, $organizationId]
        );
    }

    public function editNote(int $noteId, int $organizationId, string $newBody, int $editorId): int
    {
        return $this->db->transaction(function (Database $db) use ($noteId, $organizationId, $newBody, $editorId): int {
            $note = $db->fetchOne('SELECT * FROM case_notes WHERE id = ? AND organization_id = ? LIMIT 1 FOR UPDATE', [$noteId, $organizationId]);
            if ($note === null) {
                return 0;
            }
            $now = gmdate('Y-m-d H:i:s');
            $db->execute(
                'INSERT INTO case_note_revisions (organization_id, case_note_id, version, body, edited_by, edited_at)
                 VALUES (?, ?, ?, ?, ?, ?)',
                [$organizationId, $noteId, (int) $note['version'], (string) $note['body'], $editorId, $now]
            );
            $nextVersion = ((int) $note['version']) + 1;
            $db->execute(
                'UPDATE case_notes SET body = ?, version = ?, updated_at = ? WHERE id = ? AND organization_id = ?',
                [$newBody, $nextVersion, $now, $noteId, $organizationId]
            );
            return $nextVersion;
        });
    }

    /** @return list<array<string, mixed>> */
    public function listNotes(int $caseId, int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT n.*, u.full_name AS author_name
             FROM case_notes n
             INNER JOIN users u ON u.id = n.author_id
             WHERE n.case_id = ? AND n.organization_id = ?
             ORDER BY n.created_at DESC, n.id DESC',
            [$caseId, $organizationId]
        );
    }

    /** @param array<string, mixed>|null $details */
    public function recordEvent(int $caseId, int $organizationId, ?int $actorUserId, string $eventType, string $summary, ?array $details = null): void
    {
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format('Y-m-d H:i:s.u');
        $json = $details !== null ? json_encode($details, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) : null;
        $this->db->execute(
            'INSERT INTO case_events (organization_id, case_id, actor_user_id, event_type, summary, details_json, occurred_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)',
            [$organizationId, $caseId, $actorUserId, $eventType, mb_substr($summary, 0, 255), $json, $now]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listEvents(int $caseId, int $organizationId, int $limit = 100): array
    {
        return $this->db->fetchAll(
            'SELECT e.*, u.full_name AS actor_name
             FROM case_events e
             LEFT JOIN users u ON u.id = e.actor_user_id
             WHERE e.case_id = ? AND e.organization_id = ?
             ORDER BY e.occurred_at DESC, e.id DESC
             LIMIT ?',
            [$caseId, $organizationId, $limit]
        );
    }

    /** @return array<string, int> */
    public function getDashboardStats(int $organizationId, AuthContext $ctx): array
    {
        $scopeSql = '';
        $params = [$organizationId];
        if (!$ctx->hasPermission('cases.read_all')) {
            $scopeSql = " AND (c.access_policy = 'organization' OR c.lead_analyst_id = ? OR c.created_by = ? OR EXISTS (
                SELECT 1 FROM case_members cm WHERE cm.case_id = c.id AND cm.organization_id = c.organization_id AND cm.user_id = ?
            ))";
            $params[] = $ctx->userId;
            $params[] = $ctx->userId;
            $params[] = $ctx->userId;
        }

        $row = $this->db->fetchOne(
            "SELECT
                SUM(CASE WHEN c.status != 'closed' THEN 1 ELSE 0 END) AS active_cases,
                SUM(CASE WHEN c.status != 'closed' AND c.severity IN ('high', 'critical') THEN 1 ELSE 0 END) AS high_critical_open,
                SUM(CASE WHEN c.lead_analyst_id = ? AND c.status != 'closed' THEN 1 ELSE 0 END) AS assigned_to_me,
                COUNT(*) AS total_cases
             FROM cases c
             WHERE c.organization_id = ? {$scopeSql}",
            array_merge([$ctx->userId], $params)
        );

        $artifactRow = $this->db->fetchOne(
            "SELECT COUNT(*) AS artifact_count
             FROM artifacts a
             INNER JOIN cases c ON c.id = a.case_id AND c.organization_id = a.organization_id
             WHERE a.organization_id = ? AND a.deleted_at IS NULL {$scopeSql}",
            $params
        );

        return [
            'active_cases' => (int) ($row['active_cases'] ?? 0),
            'high_critical_open' => (int) ($row['high_critical_open'] ?? 0),
            'assigned_to_me' => (int) ($row['assigned_to_me'] ?? 0),
            'total_cases' => (int) ($row['total_cases'] ?? 0),
            'artifact_count' => (int) ($artifactRow['artifact_count'] ?? 0),
        ];
    }

    /**
     * @return array{sql: string, params: list<mixed>}
     */
    private function buildVisibilityClause(int $organizationId, AuthContext $ctx): array
    {
        $sql = '';
        $params = [$organizationId];
        if (!$ctx->hasPermission('cases.read_all')) {
            $sql = " AND (c.access_policy = 'organization' OR c.lead_analyst_id = ? OR c.created_by = ? OR EXISTS (
                SELECT 1 FROM case_members cm WHERE cm.case_id = c.id AND cm.organization_id = c.organization_id AND cm.user_id = ?
            ))";
            $params[] = $ctx->userId;
            $params[] = $ctx->userId;
            $params[] = $ctx->userId;
        }
        return ['sql' => $sql, 'params' => $params];
    }

    /**
     * @return array{
     *   by_severity: array<string, int>,
     *   by_status: array<string, int>
     * }
     */
    public function getBreakdownStats(int $organizationId, AuthContext $ctx): array
    {
        $scope = $this->buildVisibilityClause($organizationId, $ctx);

        $sevCounts = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'informational' => 0];
        $sevRows = $this->db->fetchAll(
            "SELECT c.severity, COUNT(*) AS cnt FROM cases c WHERE c.organization_id = ? {$scope['sql']} GROUP BY c.severity",
            $scope['params']
        );
        foreach ($sevRows as $r) {
            $key = strtolower((string) ($r['severity'] ?? ''));
            if (array_key_exists($key, $sevCounts)) {
                $sevCounts[$key] = (int) $r['cnt'];
            }
        }

        $statusCounts = ['open' => 0, 'investigating' => 0, 'pending' => 0, 'closed' => 0];
        $statusRows = $this->db->fetchAll(
            "SELECT c.status, COUNT(*) AS cnt FROM cases c WHERE c.organization_id = ? {$scope['sql']} GROUP BY c.status",
            $scope['params']
        );
        foreach ($statusRows as $r) {
            $key = strtolower((string) ($r['status'] ?? ''));
            if (array_key_exists($key, $statusCounts)) {
                $statusCounts[$key] = (int) $r['cnt'];
            }
        }

        return [
            'by_severity' => $sevCounts,
            'by_status' => $statusCounts,
        ];
    }

    /**
     * @param array<string, string> $filters
     * @return array{items: list<array<string, mixed>>, total: int}
     */
    public function listRecentOrgTimeline(int $organizationId, AuthContext $ctx, array $filters = [], int $limit = 40, int $offset = 0): array
    {
        $scope = $this->buildVisibilityClause($organizationId, $ctx);
        $where = ["e.organization_id = ? {$scope['sql']}"];
        $params = $scope['params'];

        if (!empty($filters['event_type'])) {
            $where[] = 'e.event_type = ?';
            $params[] = (string) $filters['event_type'];
        }
        if (!empty($filters['q'])) {
            $where[] = '(e.summary LIKE ? OR c.case_key LIKE ? OR c.title LIKE ?)';
            $term = '%' . (string) $filters['q'] . '%';
            $params[] = $term;
            $params[] = $term;
            $params[] = $term;
        }

        $whereSql = implode(' AND ', $where);
        $countRow = $this->db->fetchOne(
            "SELECT COUNT(*) AS cnt
             FROM case_events e
             INNER JOIN cases c ON c.id = e.case_id AND c.organization_id = e.organization_id
             WHERE {$whereSql}",
            $params
        );
        $total = (int) ($countRow['cnt'] ?? 0);

        $items = $this->db->fetchAll(
            "SELECT e.*, c.case_key, c.title AS case_title, c.severity AS case_severity, c.status AS case_status, u.full_name AS actor_name
             FROM case_events e
             INNER JOIN cases c ON c.id = e.case_id AND c.organization_id = e.organization_id
             LEFT JOIN users u ON u.id = e.actor_user_id
             WHERE {$whereSql}
             ORDER BY e.occurred_at DESC, e.id DESC
             LIMIT ? OFFSET ?",
            array_merge($params, [$limit, $offset])
        );

        return ['items' => $items, 'total' => $total];
    }

    /** @return list<string> */
    public function listTimelineEventTypes(int $organizationId): array
    {
        $rows = $this->db->fetchAll(
            'SELECT DISTINCT event_type FROM case_events WHERE organization_id = ? ORDER BY event_type ASC',
            [$organizationId]
        );
        return array_values(array_filter(array_map(static fn (array $r): string => (string) ($r['event_type'] ?? ''), $rows)));
    }
}
