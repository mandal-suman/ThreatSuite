<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Audit;

use DateTimeImmutable;
use DateTimeZone;
use ThreatSuite\Core\Logger;
use ThreatSuite\Core\Request;

class AuditService
{
    public function __construct(
        private readonly AuditRepository $repo,
        private readonly Logger $logger
    ) {
    }

    /**
     * Record a security-relevant audit event with automatic secret redaction.
     *
     * @param array<string, mixed>|null $changeSummary
     */
    public function record(
        ?int $organizationId,
        ?int $actorUserId,
        string $actorType,
        string $actorRoleSnapshot,
        string $eventType,
        string $action,
        string $result,
        Request $request,
        ?string $entityType = null,
        ?string $entityId = null,
        ?int $caseId = null,
        ?int $artifactId = null,
        ?array $changeSummary = null,
        ?string $reasonCode = null,
        ?string $sessionRef = null
    ): void {
        try {
            $now = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d H:i:s.u');
            $this->repo->append([
                'audit_event_uid' => self::uuidV4(),
                'organization_id' => $organizationId,
                'actor_user_id' => $actorUserId,
                'actor_type' => $actorType,
                'actor_role_snapshot' => mb_substr($actorRoleSnapshot, 0, 255),
                'event_type' => $eventType,
                'action' => $action,
                'entity_type' => $entityType,
                'entity_id' => $entityId,
                'case_id' => $caseId,
                'artifact_id' => $artifactId,
                'occurred_at' => $now,
                'source_ip' => $request->ip(),
                'user_agent' => $request->userAgent(),
                'session_ref' => $sessionRef,
                'request_id' => $request->requestId(),
                'result' => $result,
                'change_summary' => AuditRedactor::redact($changeSummary),
                'reason_code' => $reasonCode,
            ]);
        } catch (\Throwable $e) {
            $this->logger->error('Failed to persist audit event', [
                'action' => $action,
                'error' => $e->getMessage(),
            ]);
        }
    }

    /** @param array<string, mixed> $filters
     *  @return array{items: list<array<string, mixed>>, total: int}
     */
    public function searchForOrganization(int $organizationId, array $filters, int $limit = 50, int $offset = 0): array
    {
        return $this->repo->searchForOrganization($organizationId, $filters, $limit, $offset);
    }

    /** @return list<array<string, mixed>> */
    public function listRecentForUser(int $organizationId, int $userId, int $limit = 30): array
    {
        return $this->repo->listRecentForUser($organizationId, $userId, $limit);
    }

    /** @return array<string, mixed>|null */
    public function findByUidForOrganization(string $uid, int $organizationId): ?array
    {
        return $this->repo->findByUidForOrganization($uid, $organizationId);
    }

    public static function uuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
    }
}
