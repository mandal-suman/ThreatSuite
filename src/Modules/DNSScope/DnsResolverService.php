<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\DNSScope;

use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\URLScope\SsrfGuard;

class DnsResolverService
{
    public const RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'CAA', 'SRV'];
    public const RESOLVERS = ['system', 'google_doh', 'cloudflare_doh'];

    private const TYPE_CODES = [
        'A' => 1, 'NS' => 2, 'CNAME' => 5, 'SOA' => 6,
        'PTR' => 12, 'MX' => 15, 'TXT' => 16, 'AAAA' => 28,
        'SRV' => 33, 'CAA' => 257,
    ];

    /**
     * Compare answers for the same DNS name/type across multiple resolvers on demand.
     * Note: recursive resolver answers are time- and resolver-dependent, not authoritative zone state.
     *
     * @param list<string> $resolverKeys
     * @return array{name: string, type: string, results: array<string, array<string, mixed>>, differs: bool, note: string}
     */
    public function compareResolvers(string $name, string $type, array $resolverKeys = ['system', 'google_doh', 'cloudflare_doh']): array
    {
        $type = strtoupper(trim($type));
        $results = [];
        $signatures = [];
        foreach ($resolverKeys as $rk) {
            if (!in_array($rk, self::RESOLVERS, true)) {
                continue;
            }
            try {
                $r = $this->resolve($name, [$type], $rk);
                $values = array_values(array_map(static fn (array $rec): string => (string) ($rec['value'] ?? ''), $r['records']));
                sort($values);
                $sig = $r['status'] . '|' . implode(',', $values);
                $signatures[] = $sig;
                $results[$rk] = ['status' => $r['status'], 'dnssec_ad' => $r['dnssec_ad'], 'values' => $values, 'count' => count($values), 'error' => null];
            } catch (\Throwable $e) {
                $results[$rk] = ['status' => 'ERROR', 'dnssec_ad' => null, 'values' => [], 'count' => 0, 'error' => $e->getMessage()];
            }
        }
        $differs = count(array_unique($signatures)) > 1;
        return [
            'name' => $name,
            'type' => $type,
            'results' => $results,
            'differs' => $differs,
            'note' => 'Recursive resolver responses are time- and resolver-dependent; differences do not automatically indicate hijacking or malicious activity.',
        ];
    }

    /**
     * Resolve DNS records using system resolver or approved DoH resolver.
     *
     * @param list<string> $types
     * @return array{status: string, dnssec_ad: ?bool, records: list<array<string, mixed>>}
     */
    public function resolve(string $name, array $types, string $resolverKey): array
    {
        if (!in_array($resolverKey, self::RESOLVERS, true)) {
            throw new ValidationException('Unsupported DNS resolver selected.');
        }
        if ($resolverKey !== 'system' && SsrfGuard::isForbiddenHostname($name)) {
            throw new ValidationException("External DoH resolvers cannot query internal/reserved hostname '{$name}'. Use the local system resolver.");
        }

        if ($resolverKey === 'system') {
            return $this->resolveSystem($name, $types);
        }

        return $this->resolveDoh($name, $types, $resolverKey);
    }

    public static function ipToPtrName(string $ip): ?string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return implode('.', array_reverse(explode('.', $ip))) . '.in-addr.arpa';
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $packed = inet_pton($ip);
            if ($packed === false) {
                return null;
            }
            $hex = bin2hex($packed);
            return implode('.', array_reverse(str_split($hex))) . '.ip6.arpa';
        }
        return null;
    }

    /**
     * @param list<string> $types
     * @return array{status: string, dnssec_ad: ?bool, records: list<array<string, mixed>>}
     */
    private function resolveSystem(string $name, array $types): array
    {
        $constMap = [
            'A' => DNS_A, 'AAAA' => DNS_AAAA, 'MX' => DNS_MX,
            'NS' => DNS_NS, 'TXT' => DNS_TXT, 'CNAME' => DNS_CNAME,
            'SOA' => DNS_SOA, 'PTR' => DNS_PTR, 'SRV' => DNS_SRV,
            'CAA' => defined('DNS_CAA') ? DNS_CAA : 0,
        ];

        $records = [];
        $now = gmdate('Y-m-d H:i:s');
        $anySuccess = false;

        foreach ($types as $type) {
            $flag = $constMap[$type] ?? null;
            if ($flag === null) {
                continue;
            }
            $res = @dns_get_record($name, $flag);
            if ($res === false) {
                continue;
            }
            $anySuccess = true;
            foreach ($res as $row) {
                $val = $this->extractSystemValue($type, $row);
                if ($val !== null) {
                    $records[] = [
                        'name' => (string) ($row['host'] ?? $name),
                        'type' => $type,
                        'value' => $val,
                        'ttl' => isset($row['ttl']) ? (int) $row['ttl'] : null,
                        'resolver' => 'system',
                        'queried_at_utc' => $now,
                    ];
                }
            }
        }

        $status = $records !== [] ? 'NOERROR' : ($anySuccess ? 'NODATA' : 'NXDOMAIN');
        return ['status' => $status, 'dnssec_ad' => null, 'records' => $records];
    }

    /** @param array<string, mixed> $row */
    private function extractSystemValue(string $type, array $row): ?string
    {
        return match ($type) {
            'A' => $row['ip'] ?? null,
            'AAAA' => $row['ipv6'] ?? null,
            'MX' => isset($row['target']) ? (($row['pri'] ?? 0) . ' ' . $row['target']) : null,
            'NS', 'CNAME', 'PTR' => $row['target'] ?? null,
            'TXT' => $row['txt'] ?? null,
            'SOA' => isset($row['mname']) ? ($row['mname'] . ' ' . ($row['rname'] ?? '') . ' serial=' . ($row['serial'] ?? '')) : null,
            'SRV' => isset($row['target']) ? sprintf('%d %d %d %s', (int) ($row['pri'] ?? 0), (int) ($row['weight'] ?? 0), (int) ($row['port'] ?? 0), $row['target']) : null,
            'CAA' => isset($row['tag'], $row['value']) ? sprintf('%d %s "%s"', (int) ($row['flags'] ?? 0), $row['tag'], $row['value']) : null,
            default => null,
        };
    }

    /**
     * @param list<string> $types
     * @return array{status: string, dnssec_ad: ?bool, records: list<array<string, mixed>>}
     */
    private function resolveDoh(string $name, array $types, string $resolverKey): array
    {
        $base = $resolverKey === 'google_doh'
            ? 'https://dns.google/resolve'
            : 'https://cloudflare-dns.com/dns-query';

        $records = [];
        $now = gmdate('Y-m-d H:i:s');
        $finalStatus = 'NODATA';
        $dnssecAd = null;

        foreach ($types as $type) {
            $query = http_build_query([
                'name' => $name,
                'type' => $type,
            ]);
            if ($resolverKey === 'google_doh') {
                $query .= '&edns_client_subnet=' . rawurlencode('0.0.0.0/0');
            }

            $ch = curl_init($base . '?' . $query);
            if ($ch === false) {
                return ['status' => 'SERVFAIL', 'dnssec_ad' => null, 'records' => $records];
            }
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_HTTPHEADER => ['Accept: application/dns-json'],
                CURLOPT_CONNECTTIMEOUT => 4,
                CURLOPT_TIMEOUT => 6,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_USERAGENT => 'ThreatSuite-DNSScope/1.0',
            ]);
            $body = curl_exec($ch);
            $errno = curl_errno($ch);
            $httpCode = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            curl_close($ch);

            if ($errno === CURLE_OPERATION_TIMEDOUT) {
                $finalStatus = 'TIMEOUT';
                continue;
            }
            if ($errno !== 0 || $httpCode >= 400 || !is_string($body)) {
                $finalStatus = 'SERVFAIL';
                continue;
            }

            $json = json_decode($body, true);
            if (!is_array($json)) {
                $finalStatus = 'SERVFAIL';
                continue;
            }

            $rcode = (int) ($json['Status'] ?? 0);
            if ($rcode === 3) {
                $finalStatus = 'NXDOMAIN';
            } elseif ($rcode === 2) {
                $finalStatus = 'SERVFAIL';
            } elseif ($rcode === 5) {
                $finalStatus = 'REFUSED';
            } elseif ($rcode === 0) {
                $finalStatus = 'NOERROR';
            }

            if (isset($json['AD'])) {
                $dnssecAd = (bool) $json['AD'];
            }

            foreach ((array) ($json['Answer'] ?? []) as $ans) {
                if (!is_array($ans)) {
                    continue;
                }
                $ansTypeCode = (int) ($ans['type'] ?? 0);
                $ansType = array_search($ansTypeCode, self::TYPE_CODES, true) ?: $type;
                $data = trim((string) ($ans['data'] ?? ''), '"');
                $records[] = [
                    'name' => rtrim((string) ($ans['name'] ?? $name), '.'),
                    'type' => $ansType,
                    'value' => $data,
                    'ttl' => isset($ans['TTL']) ? (int) $ans['TTL'] : null,
                    'resolver' => $resolverKey,
                    'queried_at_utc' => $now,
                ];
            }
        }

        if ($records === [] && $finalStatus === 'NOERROR') {
            $finalStatus = 'NODATA';
        }

        return ['status' => $finalStatus, 'dnssec_ad' => $dnssecAd, 'records' => $records];
    }
}
