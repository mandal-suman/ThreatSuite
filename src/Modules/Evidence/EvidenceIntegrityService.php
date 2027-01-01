<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Evidence;

use ThreatSuite\Core\Config;
use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Audit\AuditService;

/**
 * Bounded batch and single-artifact SHA-256 integrity verifier.
 * NEVER overwrites, repairs, or deletes mismatched originals.
 */
final class EvidenceIntegrityService
{
    public function __construct(
        private readonly Database $db,
        private readonly Config $config,
        private readonly AuditService $audit
    ) {
    }

    /** @return array{artifact_id: int, result: string, expected_sha256: string, computed_sha256: ?string, safe_reason: ?string} */
    public function verifyArtifact(array $artifact, string $workerId = 'cli'): array
    {
        $orgId = (int) $artifact['organization_id'];
        $artId = (int) $artifact['id'];
        $expected = strtolower((string) $artifact['sha256_hash']);
        $quarantineRoot = $this->config->resolvePath((string) $this->config->get('app.storage.quarantine', 'storage/quarantine'));
        $fullPath = rtrim($quarantineRoot, '/') . '/' . ltrim((string) $artifact['storage_key'], '/');

        // Path traversal safety check
        $realRoot = realpath($quarantineRoot);
        $realFile = realpath($fullPath);
        if ($realRoot === false || $realFile === false || !str_starts_with($realFile, $realRoot . DIRECTORY_SEPARATOR)) {
            $result = 'missing_file';
            $computed = null;
            $reason = 'Quarantined file missing or outside quarantine boundary.';
        } else {
            $hash = @hash_file('sha256', $realFile);
            if ($hash === false) {
                $result = 'error';
                $computed = null;
                $reason = 'Unable to read quarantined file for SHA-256 calculation.';
            } else {
                $computed = strtolower($hash);
                $result = hash_equals($expected, $computed) ? 'verified' : 'mismatch';
                $reason = $result === 'mismatch' ? 'Computed SHA-256 digest does not match intake digest.' : null;
            }
        }

        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'INSERT INTO evidence_integrity_checks (
                check_uid, organization_id, artifact_id, expected_sha256, computed_sha256,
                result, worker_id, safe_reason, checked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [AuditService::uuidV4(), $orgId, $artId, $expected, $computed, $result, $workerId, $reason, $now]
        );

        if ($result === 'verified') {
            $this->db->execute(
                "UPDATE artifacts SET integrity_status = 'verified', last_verified_at = ? WHERE id = ? AND organization_id = ?",
                [$now, $artId, $orgId]
            );
        } elseif ($result === 'mismatch' || $result === 'missing_file') {
            $this->db->execute(
                "UPDATE artifacts SET integrity_status = 'mismatch', last_verified_at = ? WHERE id = ? AND organization_id = ?",
                [$now, $artId, $orgId]
            );
            $this->audit->record(
                $orgId, null, 'system', 'system_integrity_verifier',
                'evidence', 'evidence.integrity_mismatch', 'failure',
                null, 'artifact', (string) ($artifact['artifact_uid'] ?? $artId),
                (int) ($artifact['case_id'] ?? 0) ?: null, $artId,
                ['result' => $result, 'expected_sha256' => $expected, 'computed_sha256' => $computed],
                'INTEGRITY_MISMATCH'
            );
        }

        return [
            'artifact_id' => $artId,
            'result' => $result,
            'expected_sha256' => $expected,
            'computed_sha256' => $computed,
            'safe_reason' => $reason,
        ];
    }

    /** @return array{checked: int, verified: int, mismatch: int, missing: int, error: int} */
    public function verifyBatch(int $limit = 50, string $workerId = 'cli'): array
    {
        $rows = $this->db->fetchAll(
            'SELECT * FROM artifacts WHERE deleted_at IS NULL ORDER BY COALESCE(last_verified_at, \'1970-01-01 00:00:00\') ASC LIMIT ?',
            [max(1, min(500, $limit))]
        );
        $stats = ['checked' => 0, 'verified' => 0, 'mismatch' => 0, 'missing' => 0, 'error' => 0];
        foreach ($rows as $row) {
            $res = $this->verifyArtifact($row, $workerId);
            $stats['checked']++;
            match ($res['result']) {
                'verified' => $stats['verified']++,
                'mismatch' => $stats['mismatch']++,
                'missing_file' => $stats['missing']++,
                default => $stats['error']++,
            };
        }
        return $stats;
    }
}
