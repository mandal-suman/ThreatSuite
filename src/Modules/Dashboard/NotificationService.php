<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Dashboard;

use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Audit\AuditService;

/**
 * Tenant- and permission-scoped persisted notification center with deduplication.
 */
final class NotificationService
{
    public function __construct(private readonly Database $db)
    {
    }

    public function notify(
        int $organizationId,
        int $recipientUserId,
        string $category,
        string $severity,
        string $title,
        string $message,
        ?string $targetUrl = null,
        ?string $dedupKey = null
    ): void {
        $sev = in_array($severity, ['info', 'warning', 'critical'], true) ? $severity : 'info';
        $safeUrl = ($targetUrl !== null && str_starts_with($targetUrl, '/') && !str_starts_with($targetUrl, '//')) ? mb_substr($targetUrl, 0, 255) : null;
        $this->db->execute(
            'INSERT IGNORE INTO platform_notifications (
                notification_uid, organization_id, recipient_user_id, category, severity,
                title, message, target_url, dedup_key, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                AuditService::uuidV4(), $organizationId, $recipientUserId,
                mb_substr($category, 0, 64), $sev,
                mb_substr($title, 0, 200), mb_substr($message, 0, 500),
                $safeUrl, $dedupKey !== null ? mb_substr($dedupKey, 0, 191) : null,
                gmdate('Y-m-d H:i:s'),
            ]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listUnread(int $organizationId, int $userId, int $limit = 20): array
    {
        return $this->db->fetchAll(
            'SELECT * FROM platform_notifications
             WHERE organization_id = ? AND recipient_user_id = ? AND read_at IS NULL
             ORDER BY created_at DESC LIMIT ?',
            [$organizationId, $userId, max(1, min(100, $limit))]
        );
    }

    public function markRead(int $organizationId, int $userId, string $notificationUid): bool
    {
        return $this->db->execute(
            'UPDATE platform_notifications SET read_at = ?
             WHERE organization_id = ? AND recipient_user_id = ? AND notification_uid = ? AND read_at IS NULL',
            [gmdate('Y-m-d H:i:s'), $organizationId, $userId, $notificationUid]
        ) === 1;
    }
}
