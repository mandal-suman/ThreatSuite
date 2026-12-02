<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\IOCVault;

use ThreatSuite\Core\Exceptions\ValidationException;

final class IocNormalizer
{
    public const TYPES = ['ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256'];
    public const THREAT_LEVELS = ['info', 'low', 'medium', 'high', 'critical'];
    public const TLP_LEVELS = ['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'];
    public const DISPOSITIONS = ['active', 'expired', 'revoked', 'false_positive', 'allowlisted'];

    /**
     * Validate and normalize an indicator while preserving the original observed value.
     *
     * @return array{type: string, original: string, normalized: string, is_private_or_reserved: bool}
     */
    public static function normalize(string $type, string $rawValue): array
    {
        $type = strtolower(trim($type));
        $original = trim($rawValue);

        if (!in_array($type, self::TYPES, true)) {
            throw new ValidationException("Unsupported indicator type '{$type}'.", ['indicator_type' => 'Unsupported IOC type.']);
        }
        if ($original === '' || mb_strlen($original) > 2048) {
            throw new ValidationException('Indicator value must be 1–2048 characters.', ['value' => 'Invalid indicator length.']);
        }

        return match ($type) {
            'ipv4' => self::normalizeIpv4($original),
            'ipv6' => self::normalizeIpv6($original),
            'domain' => self::normalizeDomain($original),
            'url' => self::normalizeUrl($original),
            'email' => self::normalizeEmail($original),
            'md5' => self::normalizeHash($original, 'md5', 32),
            'sha1' => self::normalizeHash($original, 'sha1', 40),
            'sha256' => self::normalizeHash($original, 'sha256', 64),
        };
    }

    public static function isPrivateOrReservedIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return true;
        }
        // Explicitly cover CGNAT (100.64.0.0/10) and RFC 5737 TEST-NETs
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $long = ip2long($ip);
            if ($long !== false) {
                $unsigned = (int) sprintf('%u', $long);
                $cidrs = [
                    [ip2long('100.64.0.0'), ip2long('100.127.255.255')],
                    [ip2long('192.0.2.0'), ip2long('192.0.2.255')],
                    [ip2long('198.51.100.0'), ip2long('198.51.100.255')],
                    [ip2long('203.0.113.0'), ip2long('203.0.113.255')],
                ];
                foreach ($cidrs as [$start, $end]) {
                    if ($start !== false && $end !== false && $unsigned >= (int) sprintf('%u', $start) && $unsigned <= (int) sprintf('%u', $end)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** @return array{type: string, original: string, normalized: string, is_private_or_reserved: bool} */
    private static function normalizeIpv4(string $original): array
    {
        $candidate = self::defang($original);
        if (filter_var($candidate, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            throw new ValidationException('Invalid IPv4 address.', ['value' => 'Enter a valid IPv4 address.']);
        }
        $packed = inet_pton($candidate);
        $canonical = $packed !== false ? (inet_ntop($packed) ?: $candidate) : $candidate;
        return [
            'type' => 'ipv4',
            'original' => $original,
            'normalized' => $canonical,
            'is_private_or_reserved' => self::isPrivateOrReservedIp($canonical),
        ];
    }

    /** @return array{type: string, original: string, normalized: string, is_private_or_reserved: bool} */
    private static function normalizeIpv6(string $original): array
    {
        $candidate = trim(self::defang($original), '[]');
        if (filter_var($candidate, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
            throw new ValidationException('Invalid IPv6 address.', ['value' => 'Enter a valid IPv6 address.']);
        }
        $packed = inet_pton($candidate);
        $canonical = $packed !== false ? strtolower(inet_ntop($packed) ?: $candidate) : strtolower($candidate);
        return [
            'type' => 'ipv6',
            'original' => $original,
            'normalized' => $canonical,
            'is_private_or_reserved' => self::isPrivateOrReservedIp($canonical),
        ];
    }

    /** @return array{type: string, original: string, normalized: string, is_private_or_reserved: bool} */
    private static function normalizeDomain(string $original): array
    {
        $domain = rtrim(strtolower(self::defang($original)), '.');
        if (function_exists('idn_to_ascii') && preg_match('/[^\x20-\x7E]/', $domain) === 1) {
            $ascii = idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
            if (is_string($ascii) && $ascii !== '') {
                $domain = strtolower($ascii);
            }
        }
        if (
            $domain === '' ||
            strlen($domain) > 253 ||
            !str_contains($domain, '.') ||
            filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false
        ) {
            throw new ValidationException('Malformed domain name.', ['value' => 'Enter a valid domain name (e.g. example.com).']);
        }

        $isInternal = str_ends_with($domain, '.local') || str_ends_with($domain, '.internal') || str_ends_with($domain, '.lan');
        return [
            'type' => 'domain',
            'original' => $original,
            'normalized' => $domain,
            'is_private_or_reserved' => $isInternal,
        ];
    }

    /** @return array{type: string, original: string, normalized: string, is_private_or_reserved: bool} */
    private static function normalizeUrl(string $original): array
    {
        $candidate = self::defang($original);
        $parts = parse_url($candidate);
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
            throw new ValidationException('Invalid URL format.', ['value' => 'Enter a valid http:// or https:// URL.']);
        }

        $scheme = strtolower((string) $parts['scheme']);
        if (!in_array($scheme, ['http', 'https'], true)) {
            throw new ValidationException('Unsupported URL scheme (only http and https are supported).', ['value' => 'Only http:// and https:// URLs are supported.']);
        }

        $host = rtrim(strtolower((string) $parts['host']), '.');
        $isPrivate = false;
        $trimmedHost = trim($host, '[]');
        if (filter_var($trimmedHost, FILTER_VALIDATE_IP) !== false) {
            $isPrivate = self::isPrivateOrReservedIp($trimmedHost);
            if (str_contains($trimmedHost, ':')) {
                $host = '[' . $trimmedHost . ']';
            }
        } else {
            if (function_exists('idn_to_ascii') && preg_match('/[^\x20-\x7E]/', $host) === 1) {
                $ascii = idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
                if (is_string($ascii) && $ascii !== '') {
                    $host = strtolower($ascii);
                }
            }
            $isPrivate = ($host === 'localhost' || str_ends_with($host, '.local') || str_ends_with($host, '.internal'));
        }

        $port = isset($parts['port']) ? (int) $parts['port'] : null;
        $portStr = '';
        if ($port !== null && !(($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443))) {
            $portStr = ':' . $port;
        }

        // Preserve path & query case sensitivity per COR-01!
        $path = $parts['path'] ?? '/';
        if ($path === '') {
            $path = '/';
        }
        $query = isset($parts['query']) && $parts['query'] !== '' ? '?' . $parts['query'] : '';
        $normalized = mb_substr($scheme . '://' . $host . $portStr . $path . $query, 0, 768);

        return [
            'type' => 'url',
            'original' => $original,
            'normalized' => $normalized,
            'is_private_or_reserved' => $isPrivate,
        ];
    }

    /** @return array{type: string, original: string, normalized: string, is_private_or_reserved: bool} */
    private static function normalizeEmail(string $original): array
    {
        $clean = self::defang($original);
        if (filter_var($clean, FILTER_VALIDATE_EMAIL) === false) {
            throw new ValidationException('Invalid email address.', ['value' => 'Enter a valid email address.']);
        }
        [$local, $domain] = explode('@', $clean, 2);
        $normDomain = self::normalizeDomain($domain)['normalized'];
        return [
            'type' => 'email',
            'original' => $original,
            'normalized' => $local . '@' . $normDomain,
            'is_private_or_reserved' => false,
        ];
    }

    /** @return array{type: string, original: string, normalized: string, is_private_or_reserved: bool} */
    private static function normalizeHash(string $original, string $type, int $expectedLen): array
    {
        $hex = strtolower(trim($original));
        if (strlen($hex) !== $expectedLen || !ctype_xdigit($hex)) {
            throw new ValidationException("Invalid {$type} hash (expected {$expectedLen} hex characters).", ['value' => "Enter a valid {$expectedLen}-character hexadecimal {$type} hash."]);
        }
        return [
            'type' => $type,
            'original' => $original,
            'normalized' => $hex,
            'is_private_or_reserved' => false,
        ];
    }

    public static function defang(string $value): string
    {
        $s = str_ireplace(['hxxp://', 'hxxps://', '[.]', '(.)', '[@]', '(@)'], ['http://', 'https://', '.', '.', '@', '@'], trim($value));
        return $s;
    }
}
