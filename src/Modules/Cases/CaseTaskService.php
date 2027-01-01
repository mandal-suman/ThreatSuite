<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Cases;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Rbac\AuthContext;

/**
 * Lightweight guided investigation task lists inside cases.
 * Completed tasks remain in history (never hard-deleted).
 */
final class CaseTaskService
{
    public const STATUSES = ['todo', 'in_progress', 'blocked', 'completed', 'cancelled'];

    public function __construct(
        private readonly Database $db,
        private readonly CaseService $caseService,
        private readonly AuditService $audit
    ) {
    }

    /** @return array<string, list<array{title: string, category: string, priority: string, instructions: string}>> */
    public static function templates(): array
    {
        return [
            'phishing' => [
                ['title' => 'Verify quarantine SHA-256 and preserve original .eml', 'category' => 'evidence', 'priority' => 'high', 'instructions' => 'Confirm original bytes are intact in the Evidence Vault.'],
                ['title' => 'Inspect Received chain, sender alignment & auth headers', 'category' => 'analysis', 'priority' => 'high', 'instructions' => 'Distinguish header-claimed SPF/DKIM/DMARC from verified results.'],
                ['title' => 'Pivot suspicious URLs to URLScope and domains to DNSScope', 'category' => 'analysis', 'priority' => 'medium', 'instructions' => 'Avoid opening links in a browser; inspect passively first.'],
                ['title' => 'Check attachment hashes with CIRCL Hashlookup if needed', 'category' => 'enrichment', 'priority' => 'medium', 'instructions' => 'Never upload attachments to external services.'],
                ['title' => 'Record analyst verdict, dispositions & generate snapshot report', 'category' => 'reporting', 'priority' => 'medium', 'instructions' => 'Separate observations from judgement.'],
            ],
            'brute_force_log' => [
                ['title' => 'Review LogSleuth parser quality and unmatched line count', 'category' => 'evidence', 'priority' => 'high', 'instructions' => 'Ensure timezone normalization and malformed lines are documented.'],
                ['title' => 'Validate auth-failure bursts and check source IP sightings', 'category' => 'analysis', 'priority' => 'high', 'instructions' => 'Confirm whether successful logins followed failed attempts.'],
                ['title' => 'Enrich public source IPs with IPinfo Lite (context only)', 'category' => 'enrichment', 'priority' => 'low', 'instructions' => 'Note ASN/country is network context, not abuse reputation.'],
                ['title' => 'Promote confirmed relevant IOCs and record closure summary', 'category' => 'reporting', 'priority' => 'medium', 'instructions' => 'Link findings to exact line numbers.'],
            ],
            'suspicious_url' => [
                ['title' => 'Inspect URL lexical/punycode signals in URLScope', 'category' => 'analysis', 'priority' => 'high', 'instructions' => 'Check for userinfo tricks, shorteners, or sensitive query parameters.'],
                ['title' => 'Review DNS records & RDAP registration metadata in DNSScope', 'category' => 'analysis', 'priority' => 'medium', 'instructions' => 'Registrant PII is stripped by policy.'],
                ['title' => 'Check existing IOCVault sightings and correlations', 'category' => 'correlation', 'priority' => 'medium', 'instructions' => 'Treat missing matches as unknown, not safe.'],
            ],
            'general_ioc' => [
                ['title' => 'Normalize indicator and verify private/reserved flag', 'category' => 'validation', 'priority' => 'medium', 'instructions' => 'Preserve original observed representation.'],
                ['title' => 'Review cross-case correlations and sightings', 'category' => 'correlation', 'priority' => 'high', 'instructions' => 'Do not assume shared infrastructure implies same campaign.'],
                ['title' => 'Document disposition and TLP marking', 'category' => 'reporting', 'priority' => 'medium', 'instructions' => 'Verify sharing restrictions before export.'],
            ],
        ];
    }

    public function create(AuthContext $ctx, int $caseId, string $title, string $category, string $priority, ?string $instructions, ?int $assigneeId, ?string $dueAt, Request $request): string
    {
        $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        $cleanTitle = trim($title);
        if (strlen($cleanTitle) < 3) {
            throw new ValidationException('Task title must be at least 3 characters.');
        }
        $prio = in_array($priority, ['low', 'medium', 'high', 'critical'], true) ? $priority : 'medium';
        $uid = AuditService::uuidV4();
        $now = gmdate('Y-m-d H:i:s');

        $this->db->execute(
            "INSERT INTO case_tasks (
                task_uid, organization_id, case_id, title, instructions, task_category,
                priority, status, assignee_user_id, created_by, due_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'todo', ?, ?, ?, ?, ?)",
            [
                $uid, (int) $ctx->organizationId, $caseId, mb_substr($cleanTitle, 0, 200),
                $instructions !== null ? mb_substr(trim($instructions), 0, 1000) : null,
                mb_substr(trim($category) ?: 'investigation', 0, 64),
                $prio, $assigneeId, $ctx->userId,
                ($dueAt !== null && trim($dueAt) !== '') ? trim($dueAt) : null,
                $now, $now,
            ]
        );

        $this->audit->record((int) $ctx->organizationId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'cases', 'case_task.created', 'success', $request, 'case_task', $uid, $caseId, null, ['title' => $cleanTitle, 'priority' => $prio], null, $ctx->sessionRef);
        return $uid;
    }

    public function applyTemplate(AuthContext $ctx, int $caseId, string $templateKey, Request $request): int
    {
        $templates = self::templates();
        if (!isset($templates[$templateKey])) {
            throw new ValidationException("Unknown task template '{$templateKey}'.");
        }
        $count = 0;
        foreach ($templates[$templateKey] as $item) {
            $this->create($ctx, $caseId, $item['title'], $item['category'], $item['priority'], $item['instructions'], null, null, $request);
            $count++;
        }
        return $count;
    }

    public function updateStatus(AuthContext $ctx, int $caseId, string $taskUid, string $status, ?string $note, Request $request): void
    {
        $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        if (!in_array($status, self::STATUSES, true)) {
            throw new ValidationException('Invalid task status.');
        }
        $row = $this->db->fetchOne(
            'SELECT * FROM case_tasks WHERE organization_id = ? AND case_id = ? AND task_uid = ? LIMIT 1',
            [(int) $ctx->organizationId, $caseId, $taskUid]
        );
        if ($row === null) {
            throw new NotFoundException('Task not found.');
        }

        $now = gmdate('Y-m-d H:i:s');
        $completedAt = $status === 'completed' ? $now : ($row['completed_at'] ?? null);
        $this->db->execute(
            'UPDATE case_tasks SET status = ?, completion_note = COALESCE(?, completion_note), completed_at = ?, updated_at = ?
             WHERE id = ? AND organization_id = ?',
            [$status, $note !== null && trim($note) !== '' ? mb_substr(trim($note), 0, 500) : null, $completedAt, $now, (int) $row['id'], (int) $ctx->organizationId]
        );

        $this->audit->record((int) $ctx->organizationId, $ctx->userId, 'user', $ctx->roleSnapshot(), 'cases', 'case_task.status_updated', 'success', $request, 'case_task', $taskUid, $caseId, null, ['from' => $row['status'], 'to' => $status], null, $ctx->sessionRef);
    }

    /** @return list<array<string, mixed>> */
    public function listForCase(int $organizationId, int $caseId): array
    {
        return $this->db->fetchAll(
            'SELECT t.*, u.full_name AS assignee_name
             FROM case_tasks t
             LEFT JOIN users u ON u.id = t.assignee_user_id
             WHERE t.organization_id = ? AND t.case_id = ?
             ORDER BY FIELD(t.status, \'in_progress\', \'blocked\', \'todo\', \'completed\', \'cancelled\'), FIELD(t.priority, \'critical\', \'high\', \'medium\', \'low\'), t.id ASC',
            [$organizationId, $caseId]
        );
    }

    public function countIncompleteHighPriority(int $organizationId, int $caseId): int
    {
        $row = $this->db->fetchOne(
            "SELECT COUNT(*) AS cnt FROM case_tasks
             WHERE organization_id = ? AND case_id = ?
               AND priority IN ('high', 'critical')
               AND status NOT IN ('completed', 'cancelled')",
            [$organizationId, $caseId]
        );
        return (int) ($row['cnt'] ?? 0);
    }
}
