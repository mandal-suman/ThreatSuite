<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Cases;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\Audit\AuditService;

/**
 * Explicit related-case linking and closure taxonomy constants.
 * Never merges cases automatically or implies attribution solely from shared indicators.
 */
final class CaseLinkService
{
    public const RELATION_TYPES = [
        'same_ioc', 'same_sender_infra', 'same_artifact_hash', 'analyst_linked', 'possible_campaign',
    ];

    public const CLOSURE_CODES = [
        'confirmed_malicious' => 'Confirmed Malicious',
        'suspicious_inconclusive' => 'Suspicious / Inconclusive',
        'expected_benign' => 'Expected Benign',
        'false_positive' => 'False Positive',
        'policy_violation' => 'Policy Violation',
        'insufficient_evidence' => 'Insufficient Evidence',
    ];

    public function __construct(private readonly Database $db)
    {
    }

    public function link(int $organizationId, int $sourceCaseId, int $targetCaseId, string $relationType, string $explanation, bool $analystConfirmed, int $actorUserId): string
    {
        if ($sourceCaseId === $targetCaseId) {
            throw new ValidationException('Cannot link a case to itself.');
        }
        if (!in_array($relationType, self::RELATION_TYPES, true)) {
            throw new ValidationException('Invalid case link relation type.');
        }
        $cleanExplanation = trim($explanation);
        if (strlen($cleanExplanation) < 5) {
            throw new ValidationException('Provide an explanation (at least 5 characters) for linking cases.');
        }

        $uid = AuditService::uuidV4();
        $this->db->execute(
            'INSERT IGNORE INTO case_links (
                link_uid, organization_id, source_case_id, target_case_id, relation_type,
                explanation, analyst_confirmed, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$uid, $organizationId, $sourceCaseId, $targetCaseId, $relationType, mb_substr($cleanExplanation, 0, 500), $analystConfirmed ? 1 : 0, $actorUserId, gmdate('Y-m-d H:i:s')]
        );
        return $uid;
    }

    /** @return list<array<string, mixed>> */
    public function listForCase(int $organizationId, int $caseId): array
    {
        return $this->db->fetchAll(
            'SELECT l.*, c.case_key AS related_case_key, c.title AS related_case_title, c.status AS related_case_status
             FROM case_links l
             JOIN cases c ON c.organization_id = l.organization_id
               AND c.id = IF(l.source_case_id = ?, l.target_case_id, l.source_case_id)
             WHERE l.organization_id = ? AND (l.source_case_id = ? OR l.target_case_id = ?)
             ORDER BY l.created_at DESC',
            [$caseId, $organizationId, $caseId, $caseId]
        );
    }
}
