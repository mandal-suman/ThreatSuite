<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\URLScope;

use ThreatSuite\Core\Exceptions\ValidationException;

final class UrlRedirectInspector
{
    private const MAX_HOPS = 5;
    private const MAX_RESPONSE_BYTES = 65536;

    public function __construct(private readonly SsrfGuard $ssrfGuard)
    {
    }

    /**
     * Follow HTTP redirects safely up to MAX_HOPS with per-hop SSRF validation and DNS-rebinding pinning.
     * Never executes JavaScript, meta-refresh, or downloads full HTML bodies.
     *
     * @return array{hops: list<array<string, mixed>>, tls: ?array<string, mixed>, ssrf_blocked: bool}
     */
    public function inspect(string $initialUrl): array
    {
        $hops = [];
        $seen = [];
        $currentUrl = trim($initialUrl);
        $ssrfBlocked = false;
        $tlsInfo = null;

        for ($hopNum = 1; $hopNum <= self::MAX_HOPS; $hopNum++) {
            if (isset($seen[$currentUrl])) {
                $hops[] = [
                    'hop' => $hopNum,
                    'url' => $currentUrl,
                    'status_code' => null,
                    'resolved_ip' => null,
                    'policy_status' => 'loop_detected',
                    'note' => 'Redirect loop detected and stopped.',
                    'fetched_at_utc' => gmdate('Y-m-d H:i:s'),
                ];
                break;
            }
            $seen[$currentUrl] = true;

            try {
                $validated = $this->ssrfGuard->validateAndResolveUrl($currentUrl);
            } catch (ValidationException $e) {
                $ssrfBlocked = true;
                $hops[] = [
                    'hop' => $hopNum,
                    'url' => $currentUrl,
                    'status_code' => null,
                    'resolved_ip' => null,
                    'policy_status' => 'blocked_by_ssrf_policy',
                    'note' => $e->getMessage() . ' (Safety control enforced; not proof of maliciousness.)',
                    'fetched_at_utc' => gmdate('Y-m-d H:i:s'),
                ];
                break;
            }

            if ($hopNum === 1 && $validated['scheme'] === 'https') {
                $tlsInfo = $this->fetchTlsMetadata($validated['host'], $validated['port'], $validated['resolved_ip']);
            }

            $fetch = $this->fetchHeadersOnly($currentUrl, $validated['host'], $validated['port'], $validated['resolved_ip']);
            $hops[] = [
                'hop' => $hopNum,
                'url' => $currentUrl,
                'status_code' => $fetch['status_code'],
                'resolved_ip' => $validated['resolved_ip'],
                'location' => $fetch['location'],
                'content_type' => $fetch['content_type'],
                'policy_status' => $fetch['error'] === null ? 'allowed' : 'fetch_error',
                'note' => $fetch['error'] ?? 'Headers inspected safely without rendering content.',
                'fetched_at_utc' => gmdate('Y-m-d H:i:s'),
            ];

            if ($fetch['error'] !== null || $fetch['location'] === null || $fetch['status_code'] < 300 || $fetch['status_code'] >= 400) {
                break;
            }

            $currentUrl = $this->resolveRelativeRedirect($currentUrl, $fetch['location']);
        }

        return [
            'hops' => $hops,
            'tls' => $tlsInfo,
            'ssrf_blocked' => $ssrfBlocked,
        ];
    }

    /** @return array{status_code: ?int, location: ?string, content_type: ?string, error: ?string} */
    private function fetchHeadersOnly(string $url, string $host, int $port, string $resolvedIp): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            return ['status_code' => null, 'location' => null, 'content_type' => null, 'error' => 'Unable to initialize cURL.'];
        }

        $respHeaders = [];
        $resolveEntry = sprintf('%s:%d:%s', $host, $port, $resolvedIp);

        curl_setopt_array($ch, [
            CURLOPT_NOBODY => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_RESOLVE => [$resolveEntry],
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 8,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_USERAGENT => 'ThreatSuite-URLScope/1.0 (Passive-Header-Inspector)',
            CURLOPT_HEADERFUNCTION => static function ($curl, string $headerLine) use (&$respHeaders): int {
                $len = strlen($headerLine);
                if (str_contains($headerLine, ':')) {
                    [$k, $v] = explode(':', $headerLine, 2);
                    $respHeaders[strtolower(trim($k))] = trim($v);
                }
                return $len;
            },
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk): int {
                static $received = 0;
                $received += strlen($chunk);
                return $received > self::MAX_RESPONSE_BYTES ? 0 : strlen($chunk);
            },
        ]);

        curl_exec($ch);
        $errno = curl_errno($ch);
        $err = curl_error($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        if ($errno !== 0) {
            return ['status_code' => null, 'location' => null, 'content_type' => null, 'error' => 'Connection error: ' . ($err ?: 'timeout or refusal')];
        }

        return [
            'status_code' => $status > 0 ? $status : null,
            'location' => $respHeaders['location'] ?? null,
            'content_type' => $respHeaders['content-type'] ?? null,
            'error' => null,
        ];
    }

    /** @return array<string, mixed>|null */
    private function fetchTlsMetadata(string $host, int $port, string $resolvedIp): ?array
    {
        $targetIp = str_contains($resolvedIp, ':') ? "[{$resolvedIp}]" : $resolvedIp;
        $ctx = stream_context_create([
            'ssl' => [
                'capture_peer_cert' => true,
                'verify_peer' => false, // inspect even self-signed/expired certs safely without executing content
                'verify_peer_name' => false,
                'SNI_enabled' => true,
                'peer_name' => $host,
            ],
        ]);
        $client = @stream_socket_client("ssl://{$targetIp}:{$port}", $errno, $errstr, 4, STREAM_CLIENT_CONNECT, $ctx);
        if ($client === false) {
            return null;
        }
        $params = stream_context_get_params($client);
        fclose($client);
        $cert = $params['options']['ssl']['peer_certificate'] ?? null;
        if ($cert === null) {
            return null;
        }
        $parsed = @openssl_x509_parse($cert);
        if (!is_array($parsed)) {
            return null;
        }
        return [
            'subject_cn' => $parsed['subject']['CN'] ?? null,
            'issuer_cn' => $parsed['issuer']['CN'] ?? ($parsed['issuer']['O'] ?? null),
            'valid_from_utc' => isset($parsed['validFrom_time_t']) ? gmdate('Y-m-d H:i:s', (int) $parsed['validFrom_time_t']) : null,
            'valid_to_utc' => isset($parsed['validTo_time_t']) ? gmdate('Y-m-d H:i:s', (int) $parsed['validTo_time_t']) : null,
            'note' => 'A valid TLS certificate confirms transport encryption only, not trustworthiness.',
        ];
    }

    private function resolveRelativeRedirect(string $baseUrl, string $location): string
    {
        if (preg_match('#^https?://#i', $location) === 1) {
            return $location;
        }
        $parts = parse_url($baseUrl);
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
            return $location;
        }
        $origin = $parts['scheme'] . '://' . $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '');
        if (str_starts_with($location, '/')) {
            return $origin . $location;
        }
        return $origin . '/' . ltrim($location, '/');
    }
}
