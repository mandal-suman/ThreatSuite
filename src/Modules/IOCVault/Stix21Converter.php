<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\IOCVault;

/**
 * Subset STIX 2.1 converter supporting ONLY documented safe observable/indicator types:
 * IPv4, IPv6, domain-name, url, email-addr, file (MD5/SHA-1/SHA-256), Indicator, Relationship, and TLP Marking Definition.
 * Never imports executable payloads or treats external references as trusted content.
 */
final class Stix21Converter
{
    public const SPEC_VERSION = '2.1';

    /** @var array<string, string> Standard STIX 2.1 TLP marking-definition IDs */
    public const TLP_MARKING_IDS = [
        'TLP:WHITE' => 'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9',
        'TLP:CLEAR' => 'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9',
        'TLP:GREEN' => 'marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da',
        'TLP:AMBER' => 'marking-definition--f88d31f6-486f-44da-b317-01333bde0b82',
        'TLP:RED' => 'marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed',
    ];

    /**
     * Parse and validate a STIX 2.1 JSON bundle into previewable ThreatSuite IOC rows.
     *
     * @return array{supported: list<array<string, mixed>>, unsupported: list<array{type: string, id: string, reason: string}>, errors: list<string>}
     */
    public static function previewImport(string $json): array
    {
        $decoded = json_decode($json, true);
        if (!is_array($decoded) || ($decoded['type'] ?? '') !== 'bundle' || !is_array($decoded['objects'] ?? null)) {
            return ['supported' => [], 'unsupported' => [], 'errors' => ['Input is not a valid STIX 2.1 bundle object.']];
        }

        $markingMap = array_flip(self::TLP_MARKING_IDS);
        $supported = [];
        $unsupported = [];
        $errors = [];

        foreach ($decoded['objects'] as $obj) {
            if (!is_array($obj) || empty($obj['type'])) {
                $errors[] = 'Skipped malformed STIX object missing type.';
                continue;
            }
            $type = (string) $obj['type'];
            $stixId = (string) ($obj['id'] ?? 'unknown');

            if ($type === 'marking-definition' || $type === 'relationship') {
                continue; // Handled as metadata, not standalone IOC row
            }

            $tlp = 'TLP:AMBER'; // Default conservative marking — never downgrade
            foreach ((array) ($obj['object_marking_refs'] ?? []) as $ref) {
                if (is_string($ref) && isset($markingMap[$ref])) {
                    $tlp = $markingMap[$ref];
                    break;
                }
            }

            $extracted = self::extractObservable($type, $obj);
            if ($extracted === null) {
                $unsupported[] = ['type' => $type, 'id' => $stixId, 'reason' => 'Object type or pattern is outside the supported ThreatSuite STIX 2.1 matrix.'];
                continue;
            }

            foreach ($extracted as $row) {
                try {
                    $norm = IocNormalizer::normalize($row['indicator_type'], $row['value']);
                    $supported[] = [
                        'stix_id' => $stixId,
                        'indicator_type' => $norm['type'],
                        'original_value' => $row['value'],
                        'normalized_value' => $norm['normalized'],
                        'tlp' => $tlp,
                        'labels' => array_values(array_filter((array) ($obj['labels'] ?? []), 'is_string')),
                        'first_seen' => $obj['valid_from'] ?? ($obj['created'] ?? null),
                    ];
                } catch (\Throwable $e) {
                    $errors[] = sprintf('%s (%s): %s', $stixId, $type, $e->getMessage());
                }
            }
        }

        return ['supported' => $supported, 'unsupported' => $unsupported, 'errors' => $errors];
    }

    /**
     * Export authorized ThreatSuite IOC records as a STIX 2.1 bundle preserving TLP markings.
     *
     * @param list<array<string, mixed>> $iocs
     * @return array<string, mixed>
     */
    public static function exportBundle(array $iocs): array
    {
        $objects = [];
        $usedMarkings = [];
        $now = gmdate('Y-m-d\TH:i:s.000\Z');

        foreach ($iocs as $ioc) {
            $type = (string) ($ioc['indicator_type'] ?? '');
            $val = (string) ($ioc['normalized_value'] ?? '');
            $tlp = strtoupper((string) ($ioc['tlp'] ?? 'TLP:AMBER'));
            $markingId = self::TLP_MARKING_IDS[$tlp] ?? self::TLP_MARKING_IDS['TLP:AMBER'];
            $usedMarkings[$tlp] = $markingId;

            $pattern = self::buildPattern($type, $val);
            if ($pattern === null) {
                continue;
            }

            $detId = self::deterministicUuid($type . '|' . $val);
            $objects[] = [
                'type' => 'indicator',
                'spec_version' => self::SPEC_VERSION,
                'id' => 'indicator--' . $detId,
                'created' => $now,
                'modified' => $now,
                'name' => strtoupper($type) . ': ' . mb_substr($val, 0, 120),
                'pattern' => $pattern,
                'pattern_type' => 'stix',
                'valid_from' => !empty($ioc['first_seen_at']) ? gmdate('Y-m-d\TH:i:s\Z', strtotime((string) $ioc['first_seen_at'] . ' UTC') ?: time()) : $now,
                'confidence' => isset($ioc['confidence']) ? (int) $ioc['confidence'] : 50,
                'object_marking_refs' => [$markingId],
                'labels' => array_filter([(string) ($ioc['threat_level'] ?? '')]),
            ];
        }

        foreach ($usedMarkings as $tlp => $markingId) {
            $level = strtolower(str_replace('TLP:', '', $tlp));
            $objects[] = [
                'type' => 'marking-definition',
                'spec_version' => self::SPEC_VERSION,
                'id' => $markingId,
                'created' => '2017-01-20T00:00:00.000Z',
                'definition_type' => 'tlp',
                'name' => $tlp,
                'definition' => ['tlp' => $level === 'clear' ? 'white' : $level],
            ];
        }

        return [
            'type' => 'bundle',
            'id' => 'bundle--' . self::deterministicUuid('bundle|' . count($objects) . '|' . $now),
            'objects' => $objects,
        ];
    }

    /** @param array<string, mixed> $obj
     *  @return list<array{indicator_type: string, value: string}>|null
     */
    private static function extractObservable(string $type, array $obj): ?array
    {
        return match ($type) {
            'ipv4-addr' => !empty($obj['value']) ? [['indicator_type' => 'ipv4', 'value' => (string) $obj['value']]] : null,
            'ipv6-addr' => !empty($obj['value']) ? [['indicator_type' => 'ipv6', 'value' => (string) $obj['value']]] : null,
            'domain-name' => !empty($obj['value']) ? [['indicator_type' => 'domain', 'value' => (string) $obj['value']]] : null,
            'url' => !empty($obj['value']) ? [['indicator_type' => 'url', 'value' => (string) $obj['value']]] : null,
            'email-addr' => !empty($obj['value']) ? [['indicator_type' => 'email', 'value' => (string) $obj['value']]] : null,
            'file' => self::extractFileHashes($obj),
            'indicator' => self::parseSimplePattern((string) ($obj['pattern'] ?? '')),
            default => null,
        };
    }

    /** @param array<string, mixed> $obj
     *  @return list<array{indicator_type: string, value: string}>|null
     */
    private static function extractFileHashes(array $obj): ?array
    {
        $hashes = is_array($obj['hashes'] ?? null) ? $obj['hashes'] : [];
        $out = [];
        foreach (['MD5' => 'md5', 'SHA-1' => 'sha1', 'SHA-256' => 'sha256'] as $stixKey => $tsType) {
            if (!empty($hashes[$stixKey]) && is_string($hashes[$stixKey])) {
                $out[] = ['indicator_type' => $tsType, 'value' => $hashes[$stixKey]];
            }
        }
        return $out !== [] ? $out : null;
    }

    /** @return list<array{indicator_type: string, value: string}>|null */
    private static function parseSimplePattern(string $pattern): ?array
    {
        if (preg_match("/^\[\s*(ipv4-addr|ipv6-addr|domain-name|url|email-addr):value\s*=\s*'([^']+)'\s*\]$/i", trim($pattern), $m) === 1) {
            $map = ['ipv4-addr' => 'ipv4', 'ipv6-addr' => 'ipv6', 'domain-name' => 'domain', 'url' => 'url', 'email-addr' => 'email'];
            return [['indicator_type' => $map[strtolower($m[1])], 'value' => $m[2]]];
        }
        if (preg_match("/^\[\s*file:hashes\.'(MD5|SHA-1|SHA-256)'\s*=\s*'([a-f0-9]+)'\s*\]$/i", trim($pattern), $m) === 1) {
            $map = ['md5' => 'md5', 'sha-1' => 'sha1', 'sha-256' => 'sha256'];
            return [['indicator_type' => $map[strtolower($m[1])], 'value' => $m[2]]];
        }
        return null;
    }

    private static function buildPattern(string $type, string $value): ?string
    {
        $escaped = str_replace("'", "\\'", $value);
        return match ($type) {
            'ipv4' => "[ipv4-addr:value = '{$escaped}']",
            'ipv6' => "[ipv6-addr:value = '{$escaped}']",
            'domain' => "[domain-name:value = '{$escaped}']",
            'url' => "[url:value = '{$escaped}']",
            'email' => "[email-addr:value = '{$escaped}']",
            'md5' => "[file:hashes.'MD5' = '{$escaped}']",
            'sha1' => "[file:hashes.'SHA-1' = '{$escaped}']",
            'sha256' => "[file:hashes.'SHA-256' = '{$escaped}']",
            default => null,
        };
    }

    private static function deterministicUuid(string $seed): string
    {
        $h = hash('sha256', $seed);
        return sprintf('%s-%s-5%s-8%s-%s', substr($h, 0, 8), substr($h, 8, 4), substr($h, 13, 3), substr($h, 17, 3), substr($h, 20, 12));
    }
}
