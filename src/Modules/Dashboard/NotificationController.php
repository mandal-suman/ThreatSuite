<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Dashboard;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Rbac\AuthContext;

final class NotificationController
{
    public function __construct(
        private readonly NotificationService $notifications,
        private readonly Database $db,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $rows = $this->db->fetchAll(
            'SELECT * FROM platform_notifications
             WHERE organization_id = ? AND recipient_user_id = ?
             ORDER BY read_at IS NOT NULL ASC, created_at DESC LIMIT 100',
            [(int) $ctx->organizationId, $ctx->userId]
        );

        return Response::html($this->view->render('dashboard/notifications', [
            'pageTitle' => 'Notifications',
            'breadcrumbs' => [['label' => 'Notifications', 'url' => '/notifications']],
            'notifications' => $rows,
            'success' => $this->sessions->flash('success'),
        ]));
    }

    /** @param array<string, string> $params */
    public function markRead(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $this->notifications->markRead((int) $ctx->organizationId, $ctx->userId, $uid);
        $this->sessions->flash('success', 'Notification marked as read.');
        return Response::redirect('/notifications');
    }
}
