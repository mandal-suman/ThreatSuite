<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Rbac\AuthContext;

class EmailHistoryService
{
    public function __construct(private readonly Database $db)
    {
    }

    /**
     * Multi-criteria historical search across EnvelopeX submissions with case visibility enforcement and pagination.
     *
     * @param array<string, string> $filters
     * @return array{items: list<array<string, mixed>>, total: int}
     */
    public function search(int $organizationId, AuthContext $ctx, array $filters, int $limit = 25, int $offset = 0): array
    {
        $where = ['s.organization_id = ?'];
        $params = [$organizationId];

        if (!$ctx->hasPermission('cases.read_all')) {
            $where[] = "(c.access_policy = 'organization' OR c.lead_analyst_id = ? OR c.created_by = ? OR EXISTS (
                SELECT 1 FROM case_members cm WHERE cm.case_id = c.id AND cm.organization_id = c.organization_id AND cm.user_id = ?
            ))";
            $params[] = $ctx->userId;
            $params[] = $ctx->userId;
            $params[] = $ctx->userId;
        }

        if (!empty($filters['q'])) {
            $term = '%' . $filters['q'] . '%';
            $where[] = '(s.subject LIKE ? OR s.from_address LIKE ? OR s.sender_domain LIKE ? OR s.to_addresses LIKE ? OR s.sha256_hash LIKE ? OR c.case_key LIKE ? OR EXISTS (SELECT 1 FROM email_urls eu WHERE eu.submission_id = s.id AND eu.organization_id = s.organization_id AND eu.normalized_url LIKE ?) OR EXISTS (SELECT 1 FROM email_received_hops eh WHERE eh.submission_id = s.id AND eh.organization_id = s.organization_id AND eh.sending_ip LIKE ?) OR EXISTS (SELECT 1 FROM email_attachments ea WHERE ea.submission_id = s.id AND ea.organization_id = s.organization_id AND (ea.sha256_hash LIKE ? OR ea.md5_hash LIKE ? OR ea.filename LIKE ?)))';
            for ($i = 0; $i < 11; $i++) {
                $params[] = $term;
            }
        }
        if (!empty($filters['sender'])) {
            $where[] = 's.from_address LIKE ?';
            $params[] = '%' . $filters['sender'] . '%';
        }
        if (!empty($filters['recipient'])) {
            $where[] = '(s.to_addresses LIKE ? OR s.cc_addresses LIKE ?)';
            $params[] = '%' . $filters['recipient'] . '%';
            $params[] = '%' . $filters['recipient'] . '%';
        }
        if (!empty($filters['domain'])) {
            $where[] = '(s.sender_domain = ? OR EXISTS (SELECT 1 FROM email_urls eu WHERE eu.submission_id = s.id AND eu.organization_id = s.organization_id AND eu.domain = ?))';
            $params[] = strtolower($filters['domain']);
            $params[] = strtolower($filters['domain']);
        }
        if (!empty($filters['ip'])) {
            $where[] = 'EXISTS (SELECT 1 FROM email_received_hops eh WHERE eh.submission_id = s.id AND eh.organization_id = s.organization_id AND eh.sending_ip = ?)';
            $params[] = strtolower($filters['ip']);
        }
        if (!empty($filters['hash'])) {
            $h = strtolower($filters['hash']);
            $where[] = '(s.sha256_hash = ? OR EXISTS (SELECT 1 FROM email_attachments ea WHERE ea.submission_id = s.id AND ea.organization_id = s.organization_id AND (ea.sha256_hash = ? OR ea.md5_hash = ? OR ea.sha1_hash = ?)))';
            $params[] = $h;
            $params[] = $h;
            $params[] = $h;
            $params[] = $h;
        }
        if (!empty($filters['verdict'])) {
            $where[] = 's.verdict = ?';
            $params[] = $filters['verdict'];
        }
        if (!empty($filters['severity'])) {
            $where[] = 's.severity = ?';
            $params[] = $filters['severity'];
        }
        if (!empty($filters['classification'])) {
            $where[] = 's.classification_code = ?';
            $params[] = $filters['classification'];
        }
        if (!empty($filters['source_type'])) {
            $where[] = 's.source_type = ?';
            $params[] = $filters['source_type'];
        }
        if (!empty($filters['analyst_id'])) {
            $where[] = 's.assigned_analyst_id = ?';
            $params[] = (int) $filters['analyst_id'];
        }
        if (!empty($filters['case_id'])) {
            $where[] = 's.case_id = ?';
            $params[] = (int) $filters['case_id'];
        }
        if (!empty($filters['date_from'])) {
            $where[] = 's.created_at >= ?';
            $params[] = $filters['date_from'] . ' 00:00:00';
        }
        if (!empty($filters['date_to'])) {
            $where[] = 's.created_at <= ?';
            $params[] = $filters['date_to'] . ' 23:59:59';
        }

        $whereSql = implode(' AND ', $where);
        $cntRow = $this->db->fetchOne(
            "SELECT COUNT(*) AS cnt FROM email_submissions s INNER JOIN cases c ON c.id = s.case_id AND c.organization_id = s.organization_id WHERE {$whereSql}",
            $params
        );
        $total = (int) ($cntRow['cnt'] ?? 0);

        $items = $this->db->fetchAll(
            "SELECT s.*, c.case_key, c.title AS case_title,
                    a.original_filename, a.artifact_uid,
                    u.full_name AS assigned_analyst_name,
                    (SELECT COUNT(*) FROM email_urls eu WHERE eu.submission_id = s.id AND eu.organization_id = s.organization_id) AS url_count,
                    (SELECT COUNT(*) FROM email_attachments ea WHERE ea.submission_id = s.id AND ea.organization_id = s.organization_id) AS attachment_count,
                    (SELECT COUNT(*) FROM email_findings ef WHERE ef.submission_id = s.id AND ef.organization_id = s.organization_id AND ef.severity IN ('high', 'critical')) AS high_findings_count
             FROM email_submissions s
             INNER JOIN cases c ON c.id = s.case_id AND c.organization_id = s.organization_id
             INNER JOIN artifacts a ON a.id = s.artifact_id AND a.organization_id = s.organization_id
             LEFT JOIN users u ON u.id = s.assigned_analyst_id
             WHERE {$whereSql}
             ORDER BY s.created_at DESC, s.id DESC
             LIMIT ? OFFSET ?",
            array_merge($params, [$limit, $offset])
        );

        return ['items' => $items, 'total' => $total];
    }

    /**
     * Group email submissions into conversation threads using Message-ID, In-Reply-To, and References.
     * Note: These headers can be forged; grouping is a structural relationship, NOT authenticated identity.
     *
     * @param list<array<string, mixed>> $submissions
     * @return list<array{thread_key: string, messages: list<array<string, mixed>>, trust_warning: string}>
     */
    public static function groupByThread(array $submissions): array
    {
        $warning = 'Message-ID, In-Reply-To, and References headers can be forged; thread grouping is not authenticated identity.';
        $msgToRoot = [];
        $groups = [];

        foreach ($submissions as $sub) {
            $msgId = self::normalizeMsgId((string) ($sub['message_id'] ?? ''));
            $inReplyTo = self::normalizeMsgId((string) ($sub['in_reply_to'] ?? ''));
            $refs = preg_split('/\s+/', trim((string) ($sub['references_header'] ?? ''))) ?: [];
            $refIds = array_values(array_filter(array_map([self::class, 'normalizeMsgId'], $refs)));

            $root = null;
            if ($refIds !== [] && isset($msgToRoot[$refIds[0]])) {
                $root = $msgToRoot[$refIds[0]];
            } elseif ($inReplyTo !== '' && isset($msgToRoot[$inReplyTo])) {
                $root = $msgToRoot[$inReplyTo];
            } elseif ($refIds !== []) {
                $root = $refIds[0];
            } elseif ($inReplyTo !== '') {
                $root = $inReplyTo;
            } elseif ($msgId !== '') {
                $root = $msgId;
            } else {
                $root = 'standalone:' . (string) ($sub['submission_uid'] ?? spl_object_id((object) $sub));
            }

            if ($msgId !== '') {
                $msgToRoot[$msgId] = $root;
            }
            if (!isset($groups[$root])) {
                $groups[$root] = ['thread_key' => $root, 'messages' => [], 'trust_warning' => $warning];
            }
            $groups[$root]['messages'][] = $sub;
        }

        return array_values($groups);
    }

    private static function normalizeMsgId(string $raw): string
    {
        return strtolower(trim($raw, " \t\n\r<>"));
    }
}
