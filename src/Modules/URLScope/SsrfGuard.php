<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\URLScope;

use ThreatSuite\Core\Exceptions\ValidationException;

final class SsrfGuard
{
    public const ALLOWED_SCHEMES = ['http', 'https'];
    public const ALLOWED_PORTS = [80, 443, 8080, 8443];

    /** @var callable(string): list<string> */
    private $dnsResolver;

    /** @param (callable(string): list<string>)|null $dnsResolver */
    public function __construct(?callable $dnsResolver = null)
    {
        $this->dnsResolver = $dnsResolver ?? [self::class, 'systemResolveIps'];
    }

    /**
     * Validate URL scheme, port, hostname, and resolved IP addresses against SSRF policy.
     *
     * @return array{scheme: string, host: string, port: int, resolved_ip: string, resolved_ips: list<string>}
     */
    public function validateAndResolveUrl(string $url): array
    {
        $parts = parse_url(trim($url));
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
            throw new ValidationException('SSRF policy blocked malformed URL.');
        }

        $scheme = strtolower((string) $parts['scheme']);
        if (!in_array($scheme, self::ALLOWED_SCHEMES, true)) {
            throw new ValidationException("SSRF policy blocked unsupported scheme '{$scheme}'.");
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new ValidationException('SSRF policy blocked URL containing embedded userinfo credentials.');
        }

        $host = rtrim(strtolower(trim((string) $parts['host'], '[]')), '.');
        $port = isset($parts['port']) ? (int) $parts['port'] : ($scheme === 'https' ? 443 : 80);
        if (!in_array($port, self::ALLOWED_PORTS, true)) {
            throw new ValidationException("SSRF policy blocked non-standard port {$port}.");
        }

        if (self::isForbiddenHostname($host)) {
            throw new ValidationException("SSRF policy blocked restricted internal hostname '{$host}'.");
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if (self::isForbiddenIp($host)) {
                throw new ValidationException("SSRF policy blocked restricted IP destination ({$host}).");
            }
            return [
                'scheme' => $scheme,
                'host' => $host,
                'port' => $port,
                'resolved_ip' => $host,
                'resolved_ips' => [$host],
            ];
        }

        $ips = ($this->dnsResolver)($host);
        if ($ips === []) {
            throw new ValidationException("DNS resolution returned no addresses for '{$host}'.");
        }

        foreach ($ips as $ip) {
            if (self::isForbiddenIp($ip)) {
                throw new ValidationException("SSRF policy blocked '{$host}' because it resolved to restricted IP ({$ip}).");
            }
        }

        return [
            'scheme' => $scheme,
            'host' => $host,
            'port' => $port,
            'resolved_ip' => $ips[0],
            'resolved_ips' => $ips,
        ];
    }

    public static function isForbiddenHostname(string $host): bool
    {
        $h = rtrim(strtolower($host), '.');
        if ($h === '' || $h === 'localhost' || $h === 'metadata' || $h === 'metadata.google.internal') {
            return true;
        }
        foreach (['.localhost', '.local', '.internal', '.lan', '.home.arpa'] as $suffix) {
            if (str_ends_with($h, $suffix)) {
                return true;
            }
        }
        return false;
    }

    public static function isForbiddenIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return true;
        }

        $packed = @inet_pton($ip);
        if ($packed === false) {
            return true;
        }

        // Unwrap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d)
        if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\x00", 10) . "\xff\xff") {
            $ipv4 = inet_ntop(substr($packed, 12, 4));
            return $ipv4 === false || self::isForbiddenIp($ipv4);
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return true;
        }

        if (strlen($packed) === 4) {
            $long = ip2long($ip);
            if ($long === false) {
                return true;
            }
            $u = (int) sprintf('%u', $long);
            $extraBlockedCidrs = [
                ['0.0.0.0', '0.255.255.255'],       // "This" network
                ['100.64.0.0', '100.127.255.255'],  // CGNAT
                ['169.254.0.0', '169.254.255.255'], // Link-local / Cloud metadata
                ['192.0.0.0', '192.0.0.255'],
                ['224.0.0.0', '255.255.255.255'],   // Multicast & reserved
            ];
            foreach ($extraBlockedCidrs as [$startIp, $endIp]) {
                $s = (int) sprintf('%u', ip2long($startIp));
                $e = (int) sprintf('%u', ip2long($endIp));
                if ($u >= $s && $u <= $e) {
                    return true;
                }
            }
            return false;
        }

        // Additional IPv6 checks: ULA fc00::/7, link-local fe80::/10, multicast ff00::/8, unspecified ::
        $firstByte = ord($packed[0]);
        if (($firstByte & 0xFE) === 0xFC) { // fc00::/7
            return true;
        }
        if ($firstByte === 0xFE && (ord($packed[1]) & 0xC0) === 0x80) { // fe80::/10
            return true;
        }
        if ($firstByte === 0xFF) { // ff00::/8
            return true;
        }
        if ($packed === str_repeat("\x00", 16) || $packed === str_repeat("\x00", 15) . "\x01") {
            return true;
        }

        return false;
    }

    /** @return list<string> */
    public static function systemResolveIps(string $host): array
    {
        $ips = [];
        $recordsA = @dns_get_record($host, DNS_A);
        if (is_array($recordsA)) {
            foreach ($recordsA as $rec) {
                if (!empty($rec['ip']) && filter_var($rec['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                    $ips[] = (string) $rec['ip'];
                }
            }
        }
        $recordsAAAA = @dns_get_record($host, DNS_AAAA);
        if (is_array($recordsAAAA)) {
            foreach ($recordsAAAA as $rec) {
                if (!empty($rec['ipv6']) && filter_var($rec['ipv6'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                    $ips[] = (string) $rec['ipv6'];
                }
            }
        }
        return array_values(array_unique($ips));
    }
}
