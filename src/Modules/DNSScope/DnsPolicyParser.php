<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\DNSScope;

final class DnsPolicyParser
{
    private const SPF_LOOKUP_MECHANISMS = ['include', 'a', 'mx', 'ptr', 'exists', 'redirect'];

    /** @return array<string, mixed> */
    public static function parseSpf(?string $txtRecord): array
    {
        if ($txtRecord === null || trim($txtRecord) === '') {
            return [
                'present' => false,
                'raw' => null,
                'mechanisms' => [],
                'dns_lookup_count' => 0,
                'all_qualifier' => null,
                'issues' => ['No SPF TXT record (v=spf1) found on domain.'],
                'note' => 'SPF TXT presence does not mean SPF passed for a specific email message.',
            ];
        }

        $tokens = preg_split('/\s+/', trim($txtRecord)) ?: [];
        $mechanisms = [];
        $lookupCount = 0;
        $allQualifier = null;
        $issues = [];

        foreach ($tokens as $tok) {
            $lower = strtolower($tok);
            if ($lower === 'v=spf1') {
                continue;
            }

            $qualifier = '+';
            $body = $lower;
            if (in_array($lower[0] ?? '', ['+', '-', '~', '?'], true)) {
                $qualifier = $lower[0];
                $body = substr($lower, 1);
            }

            if ($body === 'all') {
                $allQualifier = $qualifier . 'all';
                if ($qualifier === '+') {
                    $issues[] = 'Permissive +all allows any host to send mail for this domain.';
                } elseif ($qualifier === '?') {
                    $issues[] = 'Neutral ?all provides weak sender enforcement.';
                }
            }

            $mechName = explode(':', explode('/', explode('=', $body, 2)[0], 2)[0], 2)[0];
            if (in_array($mechName, self::SPF_LOOKUP_MECHANISMS, true)) {
                $lookupCount++;
            }
            if ($mechName === 'ptr') {
                $issues[] = 'Deprecated ptr mechanism present (discouraged by RFC 7208).';
            }

            $mechanisms[] = ['qualifier' => $qualifier, 'mechanism' => $tok];
        }

        if ($lookupCount > 10) {
            $issues[] = "SPF direct DNS-lookup mechanism count ({$lookupCount}) exceeds RFC 7208 limit of 10 (permerror risk).";
        }
        if ($allQualifier === null && !str_contains(strtolower($txtRecord), 'redirect=')) {
            $issues[] = 'SPF record lacks a terminal all mechanism or redirect modifier.';
        }

        return [
            'present' => true,
            'raw' => $txtRecord,
            'mechanisms' => $mechanisms,
            'dns_lookup_count' => $lookupCount,
            'all_qualifier' => $allQualifier,
            'issues' => $issues,
            'note' => 'SPF TXT presence and syntax do not evaluate whether a specific email passed SPF.',
        ];
    }

    /** @return array<string, mixed> */
    public static function parseDmarc(?string $txtRecord): array
    {
        if ($txtRecord === null || trim($txtRecord) === '') {
            return [
                'present' => false,
                'raw' => null,
                'policy' => null,
                'subdomain_policy' => null,
                'pct' => null,
                'adkim' => null,
                'aspf' => null,
                'rua' => null,
                'issues' => ['No _dmarc TXT record found.'],
            ];
        }

        $tags = [];
        foreach (explode(';', $txtRecord) as $part) {
            $trimmed = trim($part);
            if ($trimmed === '' || !str_contains($trimmed, '=')) {
                continue;
            }
            [$k, $v] = explode('=', $trimmed, 2);
            $tags[strtolower(trim($k))] = trim($v);
        }

        $issues = [];
        $policy = strtolower($tags['p'] ?? '');
        if ($policy === '') {
            $issues[] = 'DMARC record is missing required p= policy tag.';
        } elseif ($policy === 'none') {
            $issues[] = 'DMARC policy is p=none (monitoring only; does not reject or quarantine spoofed mail).';
        }
        $pct = isset($tags['pct']) ? (int) $tags['pct'] : 100;
        if ($pct < 100) {
            $issues[] = "DMARC enforcement percentage is pct={$pct}% (partial enforcement).";
        }

        return [
            'present' => true,
            'raw' => $txtRecord,
            'policy' => $policy ?: null,
            'subdomain_policy' => isset($tags['sp']) ? strtolower($tags['sp']) : null,
            'pct' => $pct,
            'adkim' => strtolower($tags['adkim'] ?? 'r'),
            'aspf' => strtolower($tags['aspf'] ?? 'r'),
            'rua' => $tags['rua'] ?? null,
            'issues' => $issues,
        ];
    }

    /** @return array<string, mixed> */
    public static function parseDkimTxt(?string $txtRecord, string $selector): array
    {
        if ($txtRecord === null || trim($txtRecord) === '') {
            return [
                'selector' => $selector,
                'present' => false,
                'raw' => null,
                'revoked' => false,
                'note' => 'No DKIM TXT record found for selector. Note: DNS lookup alone cannot verify a specific message signature.',
            ];
        }

        $tags = [];
        foreach (explode(';', $txtRecord) as $part) {
            $trimmed = trim($part);
            if (str_contains($trimmed, '=')) {
                [$k, $v] = explode('=', $trimmed, 2);
                $tags[strtolower(trim($k))] = trim($v);
            }
        }

        $revoked = array_key_exists('p', $tags) && trim($tags['p']) === '';
        return [
            'selector' => $selector,
            'present' => true,
            'raw' => $txtRecord,
            'key_type' => $tags['k'] ?? 'rsa',
            'revoked' => $revoked,
            'note' => $revoked
                ? 'Empty p= tag indicates this DKIM key selector is revoked.'
                : 'Public key record present; full DKIM validation requires verifying a signed message header.',
        ];
    }

    public static function computeShannonEntropy(string $label): float
    {
        $clean = strtolower(trim($label));
        $len = strlen($clean);
        if ($len === 0) {
            return 0.0;
        }
        $counts = count_chars($clean, 1);
        $entropy = 0.0;
        foreach ($counts as $c) {
            $p = $c / $len;
            $entropy -= $p * log($p, 2);
        }
        return round($entropy, 3);
    }

    /**
     * @param list<array<string, mixed>> $records
     * @return list<array{code: string, severity: string, title: string, explanation: string}>
     */
    public static function buildHeuristics(string $targetDomain, array $records): array
    {
        $heuristics = [];
        $leftmost = explode('.', $targetDomain)[0] ?? $targetDomain;
        $entropy = self::computeShannonEntropy($leftmost);
        if (strlen($leftmost) >= 10 && $entropy >= 3.6) {
            $heuristics[] = [
                'code' => 'high_label_entropy',
                'severity' => 'low',
                'title' => "Elevated domain-label entropy ({$entropy} bits/char on '{$leftmost}')",
                'explanation' => 'Heuristic threshold >= 3.6 bits/char on labels >= 10 chars. High entropy alone is not proof of DGA or maliciousness.',
            ];
        }

        $lowTtls = [];
        foreach ($records as $r) {
            if (isset($r['ttl']) && is_int($r['ttl']) && $r['ttl'] > 0 && $r['ttl'] <= 60) {
                $lowTtls[] = $r['type'] . ':' . $r['ttl'] . 's';
            }
        }
        if ($lowTtls !== []) {
            $heuristics[] = [
                'code' => 'low_ttl_observed',
                'severity' => 'informational',
                'title' => 'Short DNS TTL observed (<= 60s)',
                'explanation' => 'Observed TTLs: ' . implode(', ', array_slice(array_unique($lowTtls), 0, 5)) . '. Heuristic caveat: low TTL alone does not prove fast-flux infrastructure (CDNs and failover DNS commonly use 30–60s TTLs).',
            ];
        }

        return $heuristics;
    }
}
