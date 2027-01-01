<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Rules;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

/**
 * Scoped, expiring, audited rule suppressions.
 * No permanent unexplained global suppression is permitted.
 */
final class RuleSuppressionService
{
    public const MAX_TTL_DAYS = 365;

    public function __construct(
        private readonly Database $db,
        private readonly RbacService $rbac,
        private readonly AuditService $audit
    ) {
    }

    public function create(
        AuthContext $ctx,
        string $ruleId,
        ?string $ruleVersion,
        string $matchField,
        string $matchValue,
        string $reason,
        string $expiresAtUtc,
        ?int $caseId,
        Request $request
    ): string {
        $this->rbac->requirePermission($ctx, $caseId !== null ? 'cases.update' : 'settings.manage', $request, 'rule_suppression', $ruleId, $caseId);

        $cleanReason = trim($reason);
        if (strlen($cleanReason) < 5) {
            throw new ValidationException('Suppression requires a documented reason (minimum 5 characters).');
        }
        $expiresTs = strtotime($expiresAtUtc . ' UTC');
        if ($expiresTs === false || $expiresTs <= time()) {
            throw new ValidationException('Suppression expiry must be a valid future UTC timestamp.');
        }
        if ($expiresTs > time() + (self::MAX_TTL_DAYS * 86400)) {
            throw new ValidationException('Suppression expiry cannot exceed 365 days; permanent suppressions are disallowed.');
        }

        $uid = AuditService::uuidV4();
        $now = gmdate('Y-m-d H:i:s');
        $expiresFormatted = gmdate('Y-m-d H:i:s', $expiresTs);
        $this->db->execute(
            'INSERT INTO rule_suppressions (
                suppression_uid, organization_id, case_id, rule_id, rule_version,
                match_field, match_value, reason, approved_by, created_by, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $uid, (int) $ctx->organizationId, $caseId,
                mb_substr(trim($ruleId), 0, 96),
                $ruleVersion !== null ? mb_substr(trim($ruleVersion), 0, 32) : null,
                mb_substr(trim($matchField), 0, 64),
                mb_substr(trim($matchValue), 0, 255),
                mb_substr($cleanReason, 0, 500),
                $caseId === null ? $ctx->userId : null,
                $ctx->userId,
                $expiresFormatted,
                $now,
            ]
        );

        $this->audit->record(
            (int) $ctx->organizationId, $ctx->userId, 'user', $ctx->roleSnapshot(),
            'rules', 'rule_suppression.created', 'success', $request,
            'rule_suppression', $uid, $caseId, null,
            ['rule_id' => $ruleId, 'match_field' => $matchField, 'expires_at' => $expiresFormatted],
            null, $ctx->sessionRef
        );
        return $uid;
    }

    /** @param array<string, mixed> $event */
    public function isSuppressed(int $organizationId, string $ruleId, ?string $ruleVersion, array $event, ?int $caseId = null): bool
    {
        $now = gmdate('Y-m-d H:i:s');
        $rows = $this->db->fetchAll(
            'SELECT * FROM rule_suppressions
             WHERE organization_id = ? AND rule_id = ? AND expires_at > ?
               AND (case_id IS NULL OR case_id = ?)
               AND (rule_version IS NULL OR rule_version = ?)',
            [$organizationId, $ruleId, $now, $caseId ?? 0, $ruleVersion ?? '']
        );
        foreach ($rows as $row) {
            $field = (string) $row['match_field'];
            if (array_key_exists($field, $event) && strtolower((string) $event[$field]) === strtolower((string) $row['match_value'])) {
                return true;
            }
        }
        return false;
    }
}
