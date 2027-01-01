<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Evidence;

/**
 * Verifies exported file SHA-256 digests against an exported evidence manifest JSON.
 * Note: A hash-only manifest detects file alteration but does not by itself provide
 * cryptographic authenticity of the manifest file.
 */
final class EvidenceManifestVerifier
{
    /**
     * @param array<string, mixed> $manifest
     * @param array<string, string> $filePathByArtifactUid Map of artifact_uid => local file path
     * @return array{valid: bool, checked: int, mismatches: list<array<string, string>>, missing: list<string>}
     */
    public static function verify(array $manifest, array $filePathByArtifactUid): array
    {
        $artifacts = is_array($manifest['artifacts'] ?? null) ? $manifest['artifacts'] : [];
        $checked = 0;
        $mismatches = [];
        $missing = [];

        foreach ($artifacts as $item) {
            if (!is_array($item)) {
                continue;
            }
            $uid = (string) ($item['artifact_uid'] ?? '');
            $expected = strtolower((string) ($item['sha256_hash'] ?? ''));
            if ($uid === '' || $expected === '') {
                continue;
            }
            $path = $filePathByArtifactUid[$uid] ?? null;
            if ($path === null || !is_file($path)) {
                $missing[] = $uid;
                continue;
            }
            $computed = strtolower((string) hash_file('sha256', $path));
            $checked++;
            if (!hash_equals($expected, $computed)) {
                $mismatches[] = [
                    'artifact_uid' => $uid,
                    'expected' => $expected,
                    'computed' => $computed,
                ];
            }
        }

        return [
            'valid' => $mismatches === [] && $missing === [],
            'checked' => $checked,
            'mismatches' => $mismatches,
            'missing' => $missing,
        ];
    }
}
