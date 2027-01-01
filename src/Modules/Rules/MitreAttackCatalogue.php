<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Rules;

/**
 * Offline, versioned MITRE ATT&CK reference taxonomy for rule documentation.
 * Reference metadata only — NOT a detection engine or confirmation of compromise.
 */
final class MitreAttackCatalogue
{
    public const CATALOGUE_VERSION = 'v16.1-subset';

    /** @return array<string, array{id: string, name: string, tactic: string, version: string, url: string}> */
    public static function techniques(): array
    {
        return [
            'T1566' => ['id' => 'T1566', 'name' => 'Phishing', 'tactic' => 'Initial Access', 'version' => self::CATALOGUE_VERSION, 'url' => 'https://attack.mitre.org/techniques/T1566/'],
            'T1566.001' => ['id' => 'T1566.001', 'name' => 'Spearphishing Attachment', 'tactic' => 'Initial Access', 'version' => self::CATALOGUE_VERSION, 'url' => 'https://attack.mitre.org/techniques/T1566/001/'],
            'T1566.002' => ['id' => 'T1566.002', 'name' => 'Spearphishing Link', 'tactic' => 'Initial Access', 'version' => self::CATALOGUE_VERSION, 'url' => 'https://attack.mitre.org/techniques/T1566/002/'],
            'T1110' => ['id' => 'T1110', 'name' => 'Brute Force', 'tactic' => 'Credential Access', 'version' => self::CATALOGUE_VERSION, 'url' => 'https://attack.mitre.org/techniques/T1110/'],
            'T1595' => ['id' => 'T1595', 'name' => 'Active Scanning', 'tactic' => 'Reconnaissance', 'version' => self::CATALOGUE_VERSION, 'url' => 'https://attack.mitre.org/techniques/T1595/'],
            'T1583.001' => ['id' => 'T1583.001', 'name' => 'Domains', 'tactic' => 'Resource Development', 'version' => self::CATALOGUE_VERSION, 'url' => 'https://attack.mitre.org/techniques/T1583/001/'],
            'T1071.004' => ['id' => 'T1071.004', 'name' => 'DNS', 'tactic' => 'Command and Control', 'version' => self::CATALOGUE_VERSION, 'url' => 'https://attack.mitre.org/techniques/T1071/004/'],
            'T1190' => ['id' => 'T1190', 'name' => 'Exploit Public-Facing Application', 'tactic' => 'Initial Access', 'version' => self::CATALOGUE_VERSION, 'url' => 'https://attack.mitre.org/techniques/T1190/'],
        ];
    }

    /** @return array{id: string, name: string, tactic: string, version: string, url: string}|null */
    public static function find(?string $techniqueId): ?array
    {
        if ($techniqueId === null || $techniqueId === '') {
            return null;
        }
        return self::techniques()[strtoupper(trim($techniqueId))] ?? null;
    }
}
