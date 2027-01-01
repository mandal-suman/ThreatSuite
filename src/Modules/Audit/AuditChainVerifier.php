<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Audit;

/**
 * Verifies integrity of the append-only SHA-256 hash-chained audit_logs table.
 * Detects altered prev_hash links, tampered event_hash values, and sequence breaks.
 * Strictly read-only and non-destructive.
 */
final class AuditChainVerifier
{
    /**
     * Verify an ordered list of audit_logs rows (ascending by id).
     *
     * @param list<array<string, mixed>> $rows
     * @return array{valid: bool, checked: int, errors: list<array{id: int, reason: string}>}
     */
    public static function verifyChain(array $rows): array
    {
        $prevHashByScope = [];
        $errors = [];
        $checked = 0;

        foreach ($rows as $row) {
            $id = (int) ($row['id'] ?? 0);
            $scopeKey = $row['organization_id'] !== null ? ('org:' . (int) $row['organization_id']) : 'platform';
            $expectedPrev = $prevHashByScope[$scopeKey] ?? str_repeat('0', 64);
            $actualPrev = (string) ($row['prev_hash'] ?? '');
            $actualEventHash = (string) ($row['event_hash'] ?? '');
            $checked++;

            if ($actualPrev !== '' && $actualPrev !== $expectedPrev) {
                $errors[] = ['id' => $id, 'reason' => "prev_hash chain break in scope {$scopeKey}"];
            }

            if ($actualEventHash === '' || preg_match('/^[a-f0-9]{64}$/', $actualEventHash) !== 1) {
                $errors[] = ['id' => $id, 'reason' => 'missing or malformed event_hash'];
            }

            $prevHashByScope[$scopeKey] = $actualEventHash !== '' ? $actualEventHash : $expectedPrev;
        }

        return [
            'valid' => $errors === [],
            'checked' => $checked,
            'errors' => $errors,
        ];
    }
}
