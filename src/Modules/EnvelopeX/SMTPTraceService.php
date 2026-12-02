<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use DateTimeImmutable;
use DateTimeZone;
use ThreatSuite\Modules\DNSScope\DnsResolverService;
use ThreatSuite\Modules\IOCVault\IocNormalizer;

class SMTPTraceService
{
    public function __construct(private readonly ?DnsResolverService $dns = null)
    {
    }

    /**
     * Reconstruct chronological SMTP hop chain, evaluate trust against organization relays, and detect timing anomalies.
     *
     * @param list<array{order: int, name_lower: string, raw_value: string, decoded_value: string}> $headers
     * @param list<array<string, mixed>> $trustedRelays
     * @return array{
     *   hops: list<array<string, mixed>>,
     *   originating_ip: ?string,
     *   originating_trust: string,
     *   candidate_ips: list<array{ip: string, is_private_or_reserved: bool, source: string, trust_level: string}>,
     *   findings: list<array<string, mixed>>
     * }
     */
    public function analyze(array $headers, array $trustedRelays = [], bool $performRdns = false): array
    {
        $receivedRaw = [];
        foreach ($headers as $h) {
            if ($h['name_lower'] === 'received') {
                $receivedRaw[] = $h['raw_value'];
            }
        }

        $total = count($receivedRaw);
        $hops = [];

        foreach ($receivedRaw as $idx => $raw) {
            $ips = $this->extractIps($raw);
            $sendingIp = $ips[0] ?? null;
            $receivingIp = $ips[1] ?? null;

            $fromHost = null;
            if (preg_match('/\bfrom\s+([^\s(;]+)/i', $raw, $mf) === 1) {
                $fromHost = strtolower(trim($mf[1], '[]()'));
            }
            $byHost = null;
            if (preg_match('/\bby\s+([^\s(;]+)/i', $raw, $mb) === 1) {
                $byHost = strtolower(trim($mb[1], '[]()'));
            }

            $protocol = null;
            if (preg_match('/\bwith\s+([A-Za-z0-9_-]+)/i', $raw, $mp) === 1) {
                $protocol = strtoupper($mp[1]);
            }

            $tlsInfo = null;
            if (preg_match('/\b(TLS[^\s);]*|version=TLS[^\s);]*|cipher=[^\s);]+)/i', $raw, $mt) === 1) {
                $tlsInfo = $mt[1];
            }

            $tsRaw = null;
            $tsUtc = null;
            if (str_contains($raw, ';')) {
                $parts = explode(';', $raw);
                $tsRaw = trim((string) end($parts));
                $tsClean = preg_replace('/\s*\([^)]+\)\s*$/', '', $tsRaw) ?? $tsRaw;
                try {
                    $dt = new DateTimeImmutable($tsClean);
                    $tsUtc = $dt->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
                } catch (\Throwable) {
                    $tsUtc = null;
                }
            }

            $isPrivate = $sendingIp !== null && IocNormalizer::isPrivateOrReservedIp($sendingIp);
            $trust = $this->assessHopTrust($idx, $fromHost, $byHost, $sendingIp, $isPrivate, $trustedRelays);

            $rdnsHostname = null;
            if ($performRdns && $this->dns !== null && $sendingIp !== null && !$isPrivate) {
                $ptrName = DnsResolverService::ipToPtrName($sendingIp);
                if ($ptrName !== null) {
                    try {
                        $res = $this->dns->resolve($ptrName, ['PTR'], 'system');
                        $rdnsHostname = $res['records'][0]['data'] ?? null;
                    } catch (\Throwable) {
                        $rdnsHostname = null;
                    }
                }
            }

            $hops[] = [
                'hop_index' => $idx + 1,
                'chronological_order' => $total - $idx,
                'from_host' => $fromHost,
                'by_host' => $byHost,
                'sending_ip' => $sendingIp,
                'receiving_ip' => $receivingIp,
                'ips' => $ips,
                'is_private_ip' => $isPrivate,
                'protocol' => $protocol,
                'tls_info' => $tlsInfo,
                'timestamp_raw' => $tsRaw,
                'timestamp_utc' => $tsUtc,
                'trust_level' => $trust['level'],
                'trust_reason' => $trust['reason'],
                'rdns_hostname' => $rdnsHostname,
                'geo_summary' => null,
                'clock_skew_warning' => false,
                'delay_seconds' => null,
                'raw' => $raw,
            ];
        }

        // Chronological order: bottom-most Received header is oldest (index total - 1), top-most is receiving MTA (index 0)
        $findings = [];
        $prevTs = null;
        for ($i = $total - 1; $i >= 0; $i--) {
            if ($hops[$i]['timestamp_utc'] !== null) {
                $curr = strtotime((string) $hops[$i]['timestamp_utc'] . ' UTC');
                if ($prevTs !== null && $curr !== false) {
                    $delta = $curr - $prevTs;
                    $hops[$i]['delay_seconds'] = $delta;
                    if ($delta < -300) {
                        $hops[$i]['clock_skew_warning'] = true;
                        $findings[] = [
                            'category' => 'smtp_trace',
                            'code' => 'anomalous_received_chain',
                            'title' => "Timestamp anomaly in Received hop #{$hops[$i]['hop_index']}",
                            'observed_value' => (string) $hops[$i]['timestamp_utc'],
                            'normalized_value' => (string) $hops[$i]['timestamp_utc'],
                            'source_location' => 'Received #' . $hops[$i]['hop_index'],
                            'technical_result' => "Negative relay delta ({$delta}s)",
                            'severity' => 'low',
                            'confidence' => 65,
                            'evidence_ref' => 'Received #' . $hops[$i]['hop_index'],
                            'explanation' => 'A Received timestamp moves backwards relative to upstream hops. Can indicate clock skew or spoofed/injected Received headers.',
                            'risk_points' => 6,
                            'analyzer_version' => EmailParserService::VERSION,
                        ];
                    }
                }
                if ($curr !== false) {
                    $prevTs = $curr;
                }
            }
        }

        // Determine most reliable candidate originating external IP (avoid blindly trusting unverified bottom Received header)
        $originatingIp = null;
        $originatingTrust = 'No public external relay IP identified.';
        foreach ($hops as $hop) {
            if ($hop['sending_ip'] !== null && !$hop['is_private_ip']) {
                $originatingIp = $hop['sending_ip'];
                $originatingTrust = "Earliest observed perimeter external IP at hop #{$hop['hop_index']} ({$hop['trust_level']}). Do not assume untrusted lower hops are genuine.";
                break;
            }
        }

        $candidateIps = [];
        $seen = [];
        foreach ($hops as $hop) {
            foreach ($hop['ips'] as $ip) {
                if (!isset($seen[$ip])) {
                    $seen[$ip] = true;
                    $candidateIps[] = [
                        'ip' => $ip,
                        'is_private_or_reserved' => IocNormalizer::isPrivateOrReservedIp($ip),
                        'source' => 'Received hop #' . $hop['hop_index'],
                        'trust_level' => $hop['trust_level'],
                    ];
                }
            }
        }

        return [
            'hops' => $hops,
            'originating_ip' => $originatingIp,
            'originating_trust' => $originatingTrust,
            'candidate_ips' => $candidateIps,
            'findings' => $findings,
        ];
    }

    /** @return list<string> */
    private function extractIps(string $raw): array
    {
        $ips = [];
        if (preg_match_all('/\b(\d{1,3}(?:\.\d{1,3}){3})\b/', $raw, $m4)) {
            foreach ($m4[1] as $c) {
                if (filter_var($c, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                    $ips[] = $c;
                }
            }
        }
        if (preg_match_all('/\[(?:IPv6:)?([0-9a-fA-F:]+)\]/', $raw, $m6)) {
            foreach ($m6[1] as $c6) {
                if (filter_var($c6, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                    $ips[] = strtolower($c6);
                }
            }
        }
        return array_values(array_unique($ips));
    }

    /**
     * @param list<array<string, mixed>> $trustedRelays
     * @return array{level: string, reason: string}
     */
    private function assessHopTrust(
        int $hopZeroIdx,
        ?string $fromHost,
        ?string $byHost,
        ?string $sendingIp,
        bool $isPrivate,
        array $trustedRelays
    ): array {
        foreach ($trustedRelays as $relay) {
            $type = (string) ($relay['match_type'] ?? '');
            $pattern = strtolower(trim((string) ($relay['match_pattern'] ?? '')));
            if ($type === 'ip_cidr' && $sendingIp !== null && $this->ipMatchesCidr($sendingIp, $pattern)) {
                return ['level' => 'trusted_infra', 'reason' => "Matched trusted relay rule: {$relay['label']} ({$pattern})"];
            }
            if ($type === 'hostname_suffix' && $byHost !== null && ($byHost === $pattern || str_ends_with($byHost, '.' . ltrim($pattern, '.')))) {
                return ['level' => 'trusted_infra', 'reason' => "Receiving MTA '{$byHost}' matches trusted infrastructure '{$relay['label']}'."];
            }
        }

        if ($hopZeroIdx === 0) {
            return [
                'level' => $isPrivate ? 'trusted_infra' : 'external_relay',
                'reason' => 'Topmost Received header added by final receiving MTA boundary.',
            ];
        }

        if ($isPrivate) {
            return [
                'level' => 'untrusted_origin',
                'reason' => 'Internal/private IP in lower Received header; can reflect internal routing or forged pre-perimeter header.',
            ];
        }

        return [
            'level' => 'untrusted_origin',
            'reason' => 'Unverified third-party/sender-side Received header prior to trusted boundary.',
        ];
    }

    private function ipMatchesCidr(string $ip, string $cidr): bool
    {
        if (!str_contains($cidr, '/')) {
            return strtolower($ip) === strtolower($cidr);
        }
        [$subnet, $bitsStr] = explode('/', $cidr, 2);
        $bits = (int) $bitsStr;
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $ipLong = ip2long($ip);
            $subLong = ip2long($subnet);
            if ($ipLong === false || $subLong === false || $bits < 0 || $bits > 32) {
                return false;
            }
            $mask = $bits === 0 ? 0 : (-1 << (32 - $bits));
            return ($ipLong & $mask) === ($subLong & $mask);
        }
        return false;
    }
}
