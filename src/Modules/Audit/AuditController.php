<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Audit;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Auth\UserRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class AuditController
{
    public function __construct(
        private readonly AuditService $audit,
        private readonly UserRepository $users,
        private readonly RbacService $rbac,
        private readonly View $view,
        private readonly ?Database $db = null
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'audit.read', $request, 'audit_log');
        $orgId = (int) $ctx->organizationId;

        $page = max(1, (int) $request->query('page', 1));
        $limit = 30;
        $offset = ($page - 1) * $limit;

        $filters = [
            'actor_user_id' => trim((string) $request->query('actor_user_id', '')),
            'event_type' => trim((string) $request->query('event_type', '')),
            'action' => trim((string) $request->query('action', '')),
            'result' => trim((string) $request->query('result', '')),
            'source_ip' => trim((string) $request->query('source_ip', '')),
            'case_id' => trim((string) $request->query('case_id', '')),
            'date_from' => trim((string) $request->query('date_from', '')),
            'date_to' => trim((string) $request->query('date_to', '')),
            'q' => trim((string) $request->query('q', '')),
        ];

        $result = $this->audit->searchForOrganization($orgId, $filters, $limit, $offset);
        $orgUsers = $this->users->listOrganizationUsers($orgId);

        // AUD-12: Audit the audit viewer
        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'audit',
            'audit.view',
            'success',
            $request,
            'audit_log',
            null,
            null,
            null,
            ['filters' => array_filter($filters), 'page' => $page],
            null,
            $ctx->sessionRef
        );

        $chainResult = null;
        if ($request->query('verify_chain') === '1' && $this->db !== null) {
            $rows = $this->db->fetchAll(
                'SELECT id, organization_id, prev_hash, event_hash FROM audit_logs WHERE organization_id = ? ORDER BY id ASC LIMIT 50000',
                [$orgId]
            );
            $chainResult = AuditChainVerifier::verifyChain($rows);
        }

        return Response::html($this->view->render('admin/audit', [
            'pageTitle' => 'Activity & Audit Trail',
            'breadcrumbs' => [
                ['label' => 'Administration', 'url' => '/admin/organization'],
                ['label' => 'Activity & Audit', 'url' => '/admin/audit'],
            ],
            'events' => $result['items'],
            'total' => $result['total'],
            'page' => $page,
            'limit' => $limit,
            'filters' => $filters,
            'orgUsers' => $orgUsers,
            'chainResult' => $chainResult,
        ]));
    }

    /** @param array<string, string> $params */
    public function detail(Request $request, AuthContext $ctx, array $params): Response
    {
        $this->rbac->requirePermission($ctx, 'audit.read', $request, 'audit_log');
        $orgId = (int) $ctx->organizationId;
        $uid = (string) ($params['uid'] ?? '');

        $event = $this->audit->findByUidForOrganization($uid, $orgId);
        if ($event === null) {
            return Response::json(['error' => 'Audit event not found.'], 404);
        }

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'audit',
            'audit.inspect',
            'success',
            $request,
            'audit_log',
            $uid,
            null,
            null,
            null,
            null,
            $ctx->sessionRef
        );

        return Response::json(['event' => $event]);
    }

    public function export(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'audit.export', $request, 'audit_log');
        $orgId = (int) $ctx->organizationId;
        $format = strtolower((string) $request->query('format', 'json'));
        if (!in_array($format, ['json', 'csv'], true)) {
            $format = 'json';
        }

        $filters = [
            'actor_user_id' => trim((string) $request->query('actor_user_id', '')),
            'event_type' => trim((string) $request->query('event_type', '')),
            'action' => trim((string) $request->query('action', '')),
            'result' => trim((string) $request->query('result', '')),
            'source_ip' => trim((string) $request->query('source_ip', '')),
            'case_id' => trim((string) $request->query('case_id', '')),
            'date_from' => trim((string) $request->query('date_from', '')),
            'date_to' => trim((string) $request->query('date_to', '')),
            'q' => trim((string) $request->query('q', '')),
        ];

        $result = $this->audit->searchForOrganization($orgId, $filters, 5000, 0);
        $events = $result['items'];

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'audit',
            'audit.export',
            'success',
            $request,
            'audit_log',
            null,
            null,
            null,
            ['format' => $format, 'exported_count' => count($events), 'filters' => array_filter($filters)],
            null,
            $ctx->sessionRef
        );

        $timestamp = gmdate('Ymd-His');
        if ($format === 'csv') {
            $fh = fopen('php://temp', 'r+');
            fputcsv($fh, [
                'occurred_at_utc', 'audit_event_uid', 'actor_name', 'actor_type', 'role_snapshot',
                'event_type', 'action', 'result', 'entity_type', 'entity_id', 'case_id',
                'source_ip', 'session_ref', 'request_id', 'reason_code', 'change_summary',
            ], ',', '"', '');
            foreach ($events as $ev) {
                fputcsv($fh, [
                    AuditRedactor::safeCsvCell($ev['occurred_at']),
                    AuditRedactor::safeCsvCell($ev['audit_event_uid']),
                    AuditRedactor::safeCsvCell($ev['actor_name'] ?? 'System'),
                    AuditRedactor::safeCsvCell($ev['actor_type']),
                    AuditRedactor::safeCsvCell($ev['actor_role_snapshot']),
                    AuditRedactor::safeCsvCell($ev['event_type']),
                    AuditRedactor::safeCsvCell($ev['action']),
                    AuditRedactor::safeCsvCell($ev['result']),
                    AuditRedactor::safeCsvCell($ev['entity_type']),
                    AuditRedactor::safeCsvCell($ev['entity_id']),
                    AuditRedactor::safeCsvCell($ev['case_id']),
                    AuditRedactor::safeCsvCell($ev['source_ip']),
                    AuditRedactor::safeCsvCell($ev['session_ref']),
                    AuditRedactor::safeCsvCell($ev['request_id']),
                    AuditRedactor::safeCsvCell($ev['reason_code']),
                    AuditRedactor::safeCsvCell($ev['change_summary']),
                ], ',', '"', '');
            }
            rewind($fh);
            $csv = stream_get_contents($fh) ?: '';
            fclose($fh);
            return Response::textDownload($csv, "threatsuite-audit-{$timestamp}.csv", 'text/csv; charset=UTF-8');
        }

        $json = json_encode([
            'exported_at_utc' => gmdate('Y-m-d\TH:i:s\Z'),
            'organization_id' => $orgId,
            'count' => count($events),
            'events' => $events,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);

        return Response::textDownload($json, "threatsuite-audit-{$timestamp}.json", 'application/json; charset=UTF-8');
    }
}
