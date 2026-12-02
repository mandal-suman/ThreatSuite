<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Modules\EnvelopeX\Contracts\ParsedEmailMessage;

class HeaderAnalysisService
{
    private const KNOWN_BRANDS = [
        'microsoft.com', 'office.com', 'outlook.com', 'google.com', 'paypal.com',
        'amazon.com', 'apple.com', 'icloud.com', 'docusign.com', 'okta.com', 'github.com', 'chase.com',
    ];

    /**
     * Extract normalized identity fields, duplicate/malformed header diagnostics, and spoofing/impersonation findings.
     *
     * @return array{
     *   from: array{raw: ?string, display_name: ?string, email: ?string, domain: ?string, has_non_ascii: bool},
     *   sender: array{raw: ?string, display_name: ?string, email: ?string, domain: ?string, has_non_ascii: bool},
     *   return_path: array{raw: ?string, display_name: ?string, email: ?string, domain: ?string, has_non_ascii: bool},
     *   reply_to: array{raw: ?string, display_name: ?string, email: ?string, domain: ?string, has_non_ascii: bool},
     *   to_raw: ?string,
     *   cc_raw: ?string,
     *   bcc_raw: ?string,
     *   recipient_domains: list<string>,
     *   duplicate_headers: list<string>,
     *   malformed_count: int,
     *   findings: list<array<string, mixed>>
     * }
     */
    public function analyze(ParsedEmailMessage $parsed): array
    {
        $byName = [];
        $malformedCount = 0;
        foreach ($parsed->headers as $h) {
            $byName[$h['name_lower']][] = $h['decoded_value'] !== '' ? $h['decoded_value'] : $h['raw_value'];
            if (!empty($h['is_malformed'])) {
                $malformedCount++;
            }
        }

        $first = static fn (string $k): ?string => $byName[$k][0] ?? null;
        $joinMulti = static fn (string $k): ?string => isset($byName[$k]) ? implode(', ', $byName[$k]) : null;

        $from = $this->parseAddress($first('from'));
        $sender = $this->parseAddress($first('sender'));
        $returnPath = $this->parseAddress($first('return-path'));
        $replyTo = $this->parseAddress($first('reply-to'));
        $toRaw = $joinMulti('to');
        $ccRaw = $joinMulti('cc');
        $bccRaw = $joinMulti('bcc');

        $recipientDomains = $this->extractRecipientDomains(array_filter([$toRaw, $ccRaw, $bccRaw]));

        $duplicates = [];
        foreach (['from', 'subject', 'message-id', 'date', 'reply-to', 'return-path'] as $singleton) {
            if (count($byName[$singleton] ?? []) > 1) {
                $duplicates[] = $singleton;
            }
        }

        $findings = [];
        if ($malformedCount > 0) {
            $findings[] = $this->finding(
                'malformed_headers',
                'Malformed header lines or control characters detected',
                "{$malformedCount} header(s)",
                'headers',
                "{$malformedCount} header line(s) contained unexpected control bytes or failed structured RFC 5322 parsing.",
                'low',
                8
            );
        }

        if ($duplicates !== []) {
            $findings[] = $this->finding(
                'duplicate_singleton_headers',
                'Duplicate singleton headers detected: ' . implode(', ', $duplicates),
                implode(', ', $duplicates),
                'headers',
                'Multiple copies of headers expected to appear once (' . implode(', ', $duplicates) . ') can indicate header injection or parser-smuggling.',
                'medium',
                12
            );
        }

        if ($from['email'] === null) {
            $findings[] = $this->finding(
                'missing_from_address',
                'Missing or unparseable From email address',
                $from['raw'] ?? '(absent)',
                'From',
                'Message lacks a syntactically valid From email address.',
                'medium',
                10
            );
        }

        // Display name embeds a different email address (classic BEC/display-name spoof)
        if ($from['display_name'] !== null && preg_match('/([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})/', $from['display_name'], $dm) === 1) {
            if (strtolower($dm[1]) !== strtolower((string) $from['email'])) {
                $findings[] = $this->finding(
                    'display_name_email_spoof',
                    'Display name embeds a different email address',
                    $from['raw'] ?? $dm[1],
                    'From',
                    "Display name embeds '{$dm[1]}' while the actual sender address is '{$from['email']}'.",
                    'high',
                    25
                );
            }
        }

        // From vs Reply-To discrepancy
        if ($from['domain'] !== null && $replyTo['domain'] !== null && $from['domain'] !== $replyTo['domain']) {
            $findings[] = $this->finding(
                'suspicious_reply_to',
                'Reply-To points to a different domain than From',
                "{$from['domain']} -> {$replyTo['domain']}",
                'Reply-To',
                "From domain ({$from['domain']}) differs from Reply-To domain ({$replyTo['domain']}). This is frequently used to divert victim replies in BEC campaigns, though legitimate newsletters may also differ.",
                'medium',
                15
            );
        }

        // From vs Return-Path discrepancy
        if ($from['domain'] !== null && $returnPath['domain'] !== null && $from['domain'] !== $returnPath['domain']) {
            $findings[] = $this->finding(
                'sender_return_path_mismatch',
                'From domain differs from Return-Path (envelope bounce) domain',
                "{$from['domain']} vs {$returnPath['domain']}",
                'Return-Path',
                "Header From domain ({$from['domain']}) differs from Return-Path domain ({$returnPath['domain']}). Common in unaligned third-party senders or spoofed mail.",
                'low',
                8
            );
        }

        // From vs Sender header discrepancy
        if ($from['email'] !== null && $sender['email'] !== null && strtolower($from['email']) !== strtolower($sender['email'])) {
            $findings[] = $this->finding(
                'from_sender_mismatch',
                'From address differs from Sender header',
                "{$from['email']} vs {$sender['email']}",
                'Sender',
                "Message claims From '{$from['email']}' while Sender specifies '{$sender['email']}'.",
                'low',
                6
            );
        }

        // IDN punycode / non-ASCII homograph check
        if ($from['has_non_ascii'] || ($from['domain'] !== null && str_contains($from['domain'], 'xn--'))) {
            $findings[] = $this->finding(
                'idn_or_non_ascii_sender',
                'Non-ASCII or Punycode (IDN) characters in sender identity',
                $from['raw'] ?? (string) $from['domain'],
                'From',
                'Sender display name or domain includes non-ASCII or punycode characters; inspect visually for homoglyph impersonation.',
                'medium',
                14
            );
        }

        // Lookalike domain Levenshtein proximity to common targeted brands
        if ($from['domain'] !== null) {
            foreach (self::KNOWN_BRANDS as $brand) {
                if ($from['domain'] === $brand || str_ends_with($from['domain'], '.' . $brand)) {
                    continue;
                }
                $brandBase = explode('.', $brand)[0];
                $senderBase = explode('.', $from['domain'])[0];
                if (strlen($senderBase) >= 4 && levenshtein($senderBase, $brandBase) === 1) {
                    $findings[] = $this->finding(
                        'lookalike_sender_domain',
                        "Sender domain '{$from['domain']}' closely resembles '{$brand}'",
                        $from['domain'],
                        'From domain',
                        "Registered label '{$senderBase}' has edit distance 1 from '{$brandBase}'. High-priority lookalike review recommended (does not prove malicious intent alone).",
                        'high',
                        22
                    );
                    break;
                }
            }
        }

        // Message-ID domain consistency check
        if ($parsed->messageId !== null && str_contains($parsed->messageId, '@') && $from['domain'] !== null) {
            if (preg_match('/@([A-Za-z0-9.\-]+)>?/', $parsed->messageId, $mm) === 1) {
                $msgDomain = strtolower($mm[1]);
                if ($msgDomain !== $from['domain'] && !str_ends_with($msgDomain, '.' . $from['domain'])) {
                    $findings[] = $this->finding(
                        'message_id_domain_mismatch',
                        'Message-ID host differs from From domain',
                        "{$msgDomain} vs {$from['domain']}",
                        'Message-ID',
                        "Message-ID references host '{$msgDomain}' while From claims '{$from['domain']}'. Can indicate ESP relay generation or header fabrication.",
                        'informational',
                        4
                    );
                }
            }
        }

        return [
            'from' => $from,
            'sender' => $sender,
            'return_path' => $returnPath,
            'reply_to' => $replyTo,
            'to_raw' => $toRaw,
            'cc_raw' => $ccRaw,
            'bcc_raw' => $bccRaw,
            'recipient_domains' => $recipientDomains,
            'duplicate_headers' => $duplicates,
            'malformed_count' => $malformedCount,
            'findings' => $findings,
        ];
    }

    /** @return array{raw: ?string, display_name: ?string, email: ?string, domain: ?string, has_non_ascii: bool} */
    public function parseAddress(?string $raw): array
    {
        if ($raw === null || trim($raw) === '') {
            return ['raw' => null, 'display_name' => null, 'email' => null, 'domain' => null, 'has_non_ascii' => false];
        }
        $clean = trim($raw);
        $email = null;
        $displayName = null;

        if (preg_match('/^(.*)<([^<>\s]+@[^<>\s]+)>\s*$/s', $clean, $m) === 1) {
            $displayName = trim($m[1], " \t\"'");
            $email = strtolower(trim($m[2]));
        } elseif (preg_match('/([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})/', $clean, $m) === 1) {
            $email = strtolower(trim($m[1]));
        }

        $domain = null;
        if ($email !== null && str_contains($email, '@')) {
            $domain = rtrim(strtolower(explode('@', $email, 2)[1]), '.');
        }

        return [
            'raw' => $clean,
            'display_name' => ($displayName !== null && $displayName !== '') ? $displayName : null,
            'email' => $email,
            'domain' => $domain,
            'has_non_ascii' => preg_match('/[^\x20-\x7E]/', $clean) === 1,
        ];
    }

    /**
     * @param list<string> $rawLists
     * @return list<string>
     */
    private function extractRecipientDomains(array $rawLists): array
    {
        $domains = [];
        foreach ($rawLists as $line) {
            if (preg_match_all('/[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})/', $line, $m)) {
                foreach ($m[1] as $d) {
                    $domains[] = strtolower($d);
                }
            }
        }
        return array_values(array_unique($domains));
    }

    /** @return array<string, mixed> */
    private function finding(
        string $code,
        string $title,
        string $observed,
        string $location,
        string $explanation,
        string $severity,
        int $points
    ): array {
        return [
            'category' => 'identity',
            'code' => $code,
            'title' => $title,
            'observed_value' => $observed,
            'normalized_value' => strtolower($observed),
            'source_location' => $location,
            'technical_result' => $title,
            'severity' => $severity,
            'confidence' => 75,
            'evidence_ref' => $location,
            'explanation' => $explanation,
            'risk_points' => $points,
            'analyzer_version' => EmailParserService::VERSION,
        ];
    }
}
