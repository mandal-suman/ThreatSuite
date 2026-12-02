<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\URLScope;

use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\IOCVault\IocNormalizer;

final class UrlLexicalAnalyzer
{
    private const KNOWN_SHORTENERS = [
        'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
        'buff.ly', 'rebrand.ly', 'cutt.ly', 'rb.gy', 'shorturl.at',
    ];

    private const BRAND_KEYWORDS = [
        'paypal', 'microsoft', 'office365', 'outlook', 'google', 'apple',
        'icloud', 'okta', 'github', 'amazon', 'docusign', 'dropbox', 'chase',
    ];

    private const LURE_PATH_TOKENS = [
        'login', 'signin', 'verify', 'verification', 'password', 'reset',
        'credential', 'webmail', 'sso', 'mfa', 'invoice', 'urgent', 'secure-update',
    ];

    private const RISKY_EXTENSIONS = [
        '.exe', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.hta',
        '.iso', '.img', '.zip', '.rar', '.7z', '.apk', '.msi', '.dll',
    ];

    private const SENSITIVE_QUERY_KEYS = [
        'token', 'access_token', 'auth', 'key', 'api_key', 'apikey', 'sig',
        'signature', 'password', 'passwd', 'secret', 'session', 'sid', 'code', 'email',
    ];

    /**
     * Perform passive lexical and structural URL inspection without contacting the remote host.
     *
     * @return array{
     *   original_url: string,
     *   redacted_url: string,
     *   normalized_url: string,
     *   scheme: string,
     *   host: string,
     *   punycode_host: ?string,
     *   port: ?int,
     *   path: string,
     *   parsed_parts: array<string, mixed>,
     *   signals: list<array{code: string, severity: string, title: string, explanation: string}>,
     *   has_sensitive_query_or_userinfo: bool
     * }
     */
    public static function analyze(string $rawUrl): array
    {
        $trimmed = trim($rawUrl);
        if ($trimmed === '' || mb_strlen($trimmed) > 2048) {
            throw new ValidationException('URL must be between 1 and 2048 characters.', ['url' => 'Enter a valid URL.']);
        }

        $defanged = IocNormalizer::defang($trimmed);
        $parts = parse_url($defanged);
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
            throw new ValidationException('Unable to parse URL scheme and host.', ['url' => 'Enter a complete URL including http:// or https://.']);
        }

        $scheme = strtolower((string) $parts['scheme']);
        $hostRaw = trim((string) $parts['host']);
        $hostLower = rtrim(strtolower($hostRaw), '.');
        $port = isset($parts['port']) ? (int) $parts['port'] : null;
        $path = (string) ($parts['path'] ?? '/');
        if ($path === '') {
            $path = '/';
        }
        $query = (string) ($parts['query'] ?? '');
        $fragment = (string) ($parts['fragment'] ?? '');
        $hasUserinfo = isset($parts['user']) || isset($parts['pass']);

        $punycodeHost = null;
        $unicodeHost = $hostLower;
        if (function_exists('idn_to_ascii') && preg_match('/[^\x20-\x7E]/', $hostLower) === 1) {
            $ascii = idn_to_ascii($hostLower, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
            if (is_string($ascii) && $ascii !== '') {
                $punycodeHost = strtolower($ascii);
            }
        } elseif (function_exists('idn_to_utf8') && str_contains($hostLower, 'xn--')) {
            $punycodeHost = $hostLower;
            $utf8 = idn_to_utf8($hostLower, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
            if (is_string($utf8) && $utf8 !== '') {
                $unicodeHost = $utf8;
            }
        }

        $redactedQuery = self::redactQuery($query);
        $hasSensitiveQuery = ($redactedQuery !== $query) || $hasUserinfo;
        $redactedUrl = $scheme . '://' . ($hasUserinfo ? '[REDACTED]@' : '') . $hostLower
            . ($port !== null ? ':' . $port : '')
            . $path
            . ($redactedQuery !== '' ? '?' . $redactedQuery : '')
            . ($fragment !== '' ? '#' . $fragment : '');

        $normalizedUrl = $defanged;
        try {
            if (in_array($scheme, ['http', 'https'], true)) {
                $normalizedUrl = IocNormalizer::normalize('url', $defanged)['normalized'];
            }
        } catch (ValidationException) {
            $normalizedUrl = mb_substr($defanged, 0, 768);
        }

        $signals = [];

        if (!in_array($scheme, ['http', 'https'], true)) {
            $signals[] = [
                'code' => 'unusual_scheme',
                'severity' => 'high',
                'title' => "Non-HTTP URL scheme '{$scheme}'",
                'explanation' => 'Schemes outside http/https may invoke local handlers or obfuscated payloads.',
            ];
        }
        if ($hasUserinfo) {
            $signals[] = [
                'code' => 'userinfo_in_authority',
                'severity' => 'high',
                'title' => 'Embedded userinfo (@) in URL authority',
                'explanation' => 'Attackers use user@host syntax to disguise the true destination host after @.',
            ];
        }

        $hostCleanIp = trim($hostLower, '[]');
        if (filter_var($hostCleanIp, FILTER_VALIDATE_IP) !== false) {
            $signals[] = [
                'code' => 'ip_literal_host',
                'severity' => 'medium',
                'title' => 'URL targets a raw IP address instead of a domain name',
                'explanation' => 'Direct IP URLs bypass domain reputation and are common in staging or phishing links.',
            ];
            if (SsrfGuard::isForbiddenIp($hostCleanIp)) {
                $signals[] = [
                    'code' => 'private_or_reserved_ip_host',
                    'severity' => 'medium',
                    'title' => 'URL targets a private, loopback, or reserved IP range',
                    'explanation' => 'External fetches to private/reserved ranges are blocked by ThreatSuite SSRF controls.',
                ];
            }
        } else {
            $labels = array_values(array_filter(explode('.', $punycodeHost ?? $hostLower)));
            if (count($labels) >= 4) {
                $signals[] = [
                    'code' => 'excessive_subdomains',
                    'severity' => 'low',
                    'title' => 'Excessive subdomain depth (' . count($labels) . ' labels)',
                    'explanation' => 'Deep subdomain chains are frequently used to push decoy brand keywords left of the registrable domain.',
                ];
            }
            if (in_array($hostLower, self::KNOWN_SHORTENERS, true)) {
                $signals[] = [
                    'code' => 'url_shortener',
                    'severity' => 'low',
                    'title' => "Known URL shortener domain ({$hostLower})",
                    'explanation' => 'Shortened URLs hide the final destination; use controlled redirect inspection before trusting.',
                ];
            }
        }

        if ($port !== null && !(($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443))) {
            $signals[] = [
                'code' => 'unusual_port',
                'severity' => 'low',
                'title' => "Non-default port ({$port}) specified",
                'explanation' => 'Unusual ports may indicate non-standard web listeners or staging servers.',
            ];
        }

        if ($punycodeHost !== null || preg_match('/[^\x20-\x7E]/', $hostRaw) === 1 || str_contains($hostLower, 'xn--')) {
            $signals[] = [
                'code' => 'idn_punycode_host',
                'severity' => 'medium',
                'title' => 'Internationalized / Punycode domain representation',
                'explanation' => "Unicode '{$unicodeHost}' vs ASCII '" . ($punycodeHost ?? $hostLower) . "'. Inspect carefully for homoglyph lookalikes.",
            ];
        }

        if (preg_match('/%25[0-9a-f]{2}/i', $defanged) === 1) {
            $signals[] = [
                'code' => 'double_percent_encoding',
                'severity' => 'medium',
                'title' => 'Double percent-encoding detected in URL',
                'explanation' => 'Double-encoded characters (%25xx) can obscure paths or bypass naive lexical filters.',
            ];
        }

        $lowerPath = strtolower($path);
        foreach (self::RISKY_EXTENSIONS as $ext) {
            if (str_ends_with($lowerPath, $ext)) {
                $signals[] = [
                    'code' => 'suspicious_file_extension',
                    'severity' => 'medium',
                    'title' => "Path ends with executable or archive extension ({$ext})",
                    'explanation' => 'Verify source legitimacy before downloading or opening.',
                ];
                break;
            }
        }

        $lowerFull = strtolower($hostLower . $path . '?' . $query);
        $matchedBrands = [];
        foreach (self::BRAND_KEYWORDS as $brand) {
            if (str_contains($lowerFull, $brand) && !str_ends_with($hostLower, $brand . '.com')) {
                $matchedBrands[] = $brand;
            }
        }
        $matchedLures = [];
        foreach (self::LURE_PATH_TOKENS as $lure) {
            if (str_contains($lowerPath, $lure)) {
                $matchedLures[] = $lure;
            }
        }
        if ($matchedBrands !== [] || count($matchedLures) >= 2) {
            $signals[] = [
                'code' => 'credential_brand_lure_pattern',
                'severity' => $matchedBrands !== [] ? 'medium' : 'low',
                'title' => 'Credential lure or third-party brand keyword pattern',
                'explanation' => 'Matched terms: ' . implode(', ', array_unique(array_merge($matchedBrands, $matchedLures))) . '. Heuristic signal only; confirm domain ownership.',
            ];
        }

        if ($hasSensitiveQuery) {
            $signals[] = [
                'code' => 'sensitive_query_or_token',
                'severity' => 'informational',
                'title' => 'URL appears to contain token, credential, or session query parameters',
                'explanation' => 'External submission is restricted by privacy policy to prevent leaking tokens or PII.',
            ];
        }

        return [
            'original_url' => $trimmed,
            'redacted_url' => $redactedUrl,
            'normalized_url' => $normalizedUrl,
            'scheme' => $scheme,
            'host' => $hostLower,
            'punycode_host' => $punycodeHost,
            'port' => $port,
            'path' => $path,
            'parsed_parts' => [
                'scheme' => $scheme,
                'userinfo_present' => $hasUserinfo,
                'host' => $hostLower,
                'unicode_host' => $unicodeHost,
                'punycode_host' => $punycodeHost,
                'port' => $port,
                'path' => $path,
                'percent_decoded_path' => rawurldecode($path),
                'query_redacted' => $redactedQuery,
                'fragment' => $fragment,
            ],
            'signals' => $signals,
            'has_sensitive_query_or_userinfo' => $hasSensitiveQuery,
        ];
    }

    public static function redactQuery(string $query): string
    {
        if ($query === '') {
            return '';
        }
        $pairs = explode('&', $query);
        $redacted = [];
        foreach ($pairs as $pair) {
            if (!str_contains($pair, '=')) {
                $redacted[] = $pair;
                continue;
            }
            [$k, $v] = explode('=', $pair, 2);
            $kLower = strtolower(rawurldecode($k));
            $sensitive = false;
            foreach (self::SENSITIVE_QUERY_KEYS as $needle) {
                if (str_contains($kLower, $needle)) {
                    $sensitive = true;
                    break;
                }
            }
            $redacted[] = $sensitive ? ($k . '=[REDACTED]') : ($k . '=' . $v);
        }
        return implode('&', $redacted);
    }
}
