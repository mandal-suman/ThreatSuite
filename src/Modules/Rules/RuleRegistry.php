<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Rules;

/**
 * Governed versioned detection-rule registry shared across LogSleuth, EnvelopeX, URLScope, and DNSScope.
 * Zero eval(), zero dynamic PHP callbacks, zero shell commands.
 */
final class RuleRegistry
{
    public const RULESET_VERSION = '2.0.0';

    /** @return array<string, array<string, mixed>> */
    public static function builtInRules(): array
    {
        return [
            'LS-AUTH-001' => [
                'rule_id' => 'LS-AUTH-001',
                'rule_version' => '1.0.0',
                'module_key' => 'logsleuth',
                'name' => 'Repeated Authentication Failure Burst',
                'description' => 'Flags source IPs producing repeated failed SSH/auth attempts within a configured window.',
                'category' => 'credential_access',
                'default_severity' => 'high',
                'threshold' => 5,
                'window_seconds' => 300,
                'required_fields' => ['event_type', 'src_ip', 'timestamp_utc'],
                'conditions' => [['field' => 'event_type', 'op' => 'eq', 'value' => 'auth_failed']],
                'mitre_technique_id' => 'T1110',
                'mitre_mapping_confidence' => 'medium',
                'limitations' => 'NAT gateways, misconfigured scripts, and automated health checks can trigger repeated failures.',
            ],
            'LS-HTTP-002' => [
                'rule_id' => 'LS-HTTP-002',
                'rule_version' => '1.0.0',
                'module_key' => 'logsleuth',
                'name' => 'Elevated HTTP 4xx/5xx Error Spike',
                'description' => 'Flags source IPs triggering excessive 4xx/5xx HTTP responses.',
                'category' => 'discovery',
                'default_severity' => 'medium',
                'threshold' => 10,
                'window_seconds' => 300,
                'required_fields' => ['http_status', 'src_ip'],
                'conditions' => [['field' => 'http_status', 'op' => 'gte', 'value' => '400']],
                'mitre_technique_id' => 'T1595',
                'mitre_mapping_confidence' => 'low',
                'limitations' => 'Broken links, crawler bots, and deployments can also elevate 4xx/5xx rates.',
            ],
            'LS-HTTP-003' => [
                'rule_id' => 'LS-HTTP-003',
                'rule_version' => '1.0.0',
                'module_key' => 'logsleuth',
                'name' => 'Unusual HTTP Method',
                'description' => 'Flags HTTP methods such as PUT, DELETE, TRACE, CONNECT, or PROPFIND.',
                'category' => 'anomaly',
                'default_severity' => 'low',
                'threshold' => 1,
                'window_seconds' => 60,
                'required_fields' => ['http_method'],
                'conditions' => [['field' => 'http_method', 'op' => 'in', 'value' => ['PUT', 'DELETE', 'TRACE', 'CONNECT', 'PROPFIND']]],
                'mitre_technique_id' => null,
                'mitre_mapping_confidence' => null,
                'limitations' => 'REST APIs and WebDAV services legitimately use PUT/DELETE/PROPFIND.',
            ],
            'EX-AUTH-001' => [
                'rule_id' => 'EX-AUTH-001',
                'rule_version' => '1.0.0',
                'module_key' => 'envelopex',
                'name' => 'Email Authentication Alignment Failure',
                'description' => 'Highlights failed or misaligned SPF/DKIM/DMARC outcomes on inbound messages.',
                'category' => 'spoofing_indicator',
                'default_severity' => 'medium',
                'threshold' => 1,
                'window_seconds' => 0,
                'required_fields' => ['dmarc_result'],
                'conditions' => [['field' => 'dmarc_result', 'op' => 'in', 'value' => ['fail', 'reject', 'quarantine']]],
                'mitre_technique_id' => 'T1566',
                'mitre_mapping_confidence' => 'low',
                'limitations' => 'Mailing lists and unconfigured forwarding relays commonly break SPF/DMARC.',
            ],
            'URL-LEX-001' => [
                'rule_id' => 'URL-LEX-001',
                'rule_version' => '1.0.0',
                'module_key' => 'urlscope',
                'name' => 'Embedded Userinfo Credentials in URL',
                'description' => 'Flags URLs containing user:pass@ or misleading @ authority separators.',
                'category' => 'phishing_lure',
                'default_severity' => 'high',
                'threshold' => 1,
                'window_seconds' => 0,
                'required_fields' => ['has_userinfo'],
                'conditions' => [['field' => 'has_userinfo', 'op' => 'eq', 'value' => '1']],
                'mitre_technique_id' => 'T1566.002',
                'mitre_mapping_confidence' => 'medium',
                'limitations' => 'Heuristic lexical signal; confirm destination intent before disposition.',
            ],
        ];
    }

    /** @return array<string, mixed>|null */
    public static function get(string $ruleId): ?array
    {
        return self::builtInRules()[$ruleId] ?? null;
    }
}
