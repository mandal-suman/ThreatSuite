<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

/**
 * Hardened HTTPS transport for provider adapters.
 * Enforces TLS verification, disabled redirects, optional host allowlist,
 * bounded response size, and bounded retry with jittered backoff.
 */
final class HttpTransport
{
    public const DEFAULT_MAX_BYTES = 2097152; // 2 MB

    /** @var callable(string, string, list<string>, ?string, int): array{status: int, headers: array<string, string>, body: string, error: ?string, timed_out: bool} */
    private $sender;

    /**
     * @param (callable(string, string, list<string>, ?string): array{status: int, headers: array<string, string>, body: string, error: ?string, timed_out: bool})|(callable(string, string, list<string>, ?string, int): array{status: int, headers: array<string, string>, body: string, error: ?string, timed_out: bool})|null $sender
     * @param list<string> $allowedHosts Optional strict HTTPS host allowlist (exact lowercase hostnames)
     */
    public function __construct(
        ?callable $sender = null,
        private readonly array $allowedHosts = [],
        private readonly int $maxResponseBytes = self::DEFAULT_MAX_BYTES
    ) {
        if ($sender !== null) {
            $this->sender = static function (string $method, string $url, array $headers, ?string $body, int $maxBytes) use ($sender): array {
                return $sender($method, $url, $headers, $body);
            };
        } else {
            $this->sender = [self::class, 'curlSend'];
        }
    }

    /**
     * @param list<string> $headers
     * @param list<string> $extraAllowedHosts
     * @return array{status: int, headers: array<string, string>, body: string, error: ?string, timed_out: bool}
     */
    public function request(
        string $method,
        string $url,
        array $headers = [],
        ?string $body = null,
        int $maxRetries = 1,
        array $extraAllowedHosts = []
    ): array {
        $parsed = parse_url($url);
        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        $host = strtolower((string) ($parsed['host'] ?? ''));
        if ($scheme !== 'https' || $host === '') {
            return [
                'status' => 0,
                'headers' => [],
                'body' => '',
                'error' => 'Only HTTPS URLs with explicit hosts are permitted.',
                'timed_out' => false,
            ];
        }

        $allowlist = array_values(array_unique(array_map('strtolower', array_merge($this->allowedHosts, $extraAllowedHosts))));
        if ($allowlist !== [] && !in_array($host, $allowlist, true)) {
            return [
                'status' => 0,
                'headers' => [],
                'body' => '',
                'error' => 'Destination host is not in the provider allowlist.',
                'timed_out' => false,
            ];
        }

        $attempt = 0;
        while (true) {
            $resp = ($this->sender)($method, $url, $headers, $body, $this->maxResponseBytes);
            if (strlen($resp['body']) > $this->maxResponseBytes) {
                return [
                    'status' => 0,
                    'headers' => $resp['headers'],
                    'body' => '',
                    'error' => 'Provider response exceeded maximum allowed byte size.',
                    'timed_out' => false,
                ];
            }

            // Do not auto-retry 401/403/400/404/429/509 or policy errors
            $transient = $resp['timed_out'] || in_array($resp['status'], [502, 503, 504], true);
            if (!$transient || $attempt >= $maxRetries) {
                return $resp;
            }
            $attempt++;
            $retryAfter = isset($resp['headers']['retry-after']) ? min(5, max(1, (int) $resp['headers']['retry-after'])) : 1;
            $jitterUs = random_int(25000, 150000);
            usleep(($retryAfter * 250000) + $jitterUs);
        }
    }

    /**
     * @param list<string> $headers
     * @return array{status: int, headers: array<string, string>, body: string, error: ?string, timed_out: bool}
     */
    public static function curlSend(string $method, string $url, array $headers, ?string $body, int $maxBytes = self::DEFAULT_MAX_BYTES): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            return ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'Failed to initialize HTTP client.', 'timed_out' => false];
        }

        $respHeaders = [];
        $collected = '';
        $overflowed = false;
        $hasUserAgent = false;
        foreach ($headers as $h) {
            if (stripos($h, 'User-Agent:') === 0) {
                $hasUserAgent = true;
                break;
            }
        }

        $opts = [
            CURLOPT_CUSTOMREQUEST => strtoupper($method),
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$respHeaders): int {
                $len = strlen($line);
                if (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $respHeaders[strtolower(trim($k))] = trim($v);
                }
                return $len;
            },
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$collected, &$overflowed, $maxBytes): int {
                if ((strlen($collected) + strlen($chunk)) > $maxBytes) {
                    $overflowed = true;
                    return 0;
                }
                $collected .= $chunk;
                return strlen($chunk);
            },
        ];
        if (!$hasUserAgent) {
            $opts[CURLOPT_USERAGENT] = 'ThreatSuite/2.0 (Self-Hosted Security Investigation Workbench)';
        }
        if ($body !== null) {
            $opts[CURLOPT_POSTFIELDS] = $body;
        }
        curl_setopt_array($ch, $opts);
        curl_exec($ch);
        $errno = curl_errno($ch);
        $err = curl_error($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);

        if ($overflowed) {
            return [
                'status' => 0,
                'headers' => $respHeaders,
                'body' => '',
                'error' => 'Provider response exceeded maximum allowed byte size.',
                'timed_out' => false,
            ];
        }

        return [
            'status' => $status,
            'headers' => $respHeaders,
            'body' => $collected,
            'error' => $errno !== 0 ? ($err ?: 'HTTP transport error') : null,
            'timed_out' => $errno === CURLE_OPERATION_TIMEDOUT,
        ];
    }
}
