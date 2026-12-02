<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

final class HttpTransport
{
    /** @var callable(string, string, list<string>, ?string): array{status: int, headers: array<string, string>, body: string, error: ?string, timed_out: bool} */
    private $sender;

    /** @param (callable(string, string, list<string>, ?string): array{status: int, headers: array<string, string>, body: string, error: ?string, timed_out: bool})|null $sender */
    public function __construct(?callable $sender = null)
    {
        $this->sender = $sender ?? [self::class, 'curlSend'];
    }

    /**
     * @param list<string> $headers
     * @return array{status: int, headers: array<string, string>, body: string, error: ?string, timed_out: bool}
     */
    public function request(string $method, string $url, array $headers = [], ?string $body = null, int $maxRetries = 1): array
    {
        $attempt = 0;
        while (true) {
            $resp = ($this->sender)($method, $url, $headers, $body);
            $transient = $resp['timed_out'] || in_array($resp['status'], [429, 502, 503, 504], true);
            if (!$transient || $attempt >= $maxRetries) {
                return $resp;
            }
            $attempt++;
            $retryAfter = isset($resp['headers']['retry-after']) ? min(5, max(1, (int) $resp['headers']['retry-after'])) : 1;
            usleep($retryAfter * 250000);
        }
    }

    /**
     * @param list<string> $headers
     * @return array{status: int, headers: array<string, string>, body: string, error: ?string, timed_out: bool}
     */
    public static function curlSend(string $method, string $url, array $headers, ?string $body): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            return ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'Failed to initialize HTTP client.', 'timed_out' => false];
        }

        $respHeaders = [];
        $opts = [
            CURLOPT_CUSTOMREQUEST => strtoupper($method),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT => 'ThreatSuite/1.0 (Security-Workbench)',
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$respHeaders): int {
                $len = strlen($line);
                if (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $respHeaders[strtolower(trim($k))] = trim($v);
                }
                return $len;
            },
        ];
        if ($body !== null) {
            $opts[CURLOPT_POSTFIELDS] = $body;
        }
        curl_setopt_array($ch, $opts);
        $raw = curl_exec($ch);
        $errno = curl_errno($ch);
        $err = curl_error($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        return [
            'status' => $status,
            'headers' => $respHeaders,
            'body' => is_string($raw) ? $raw : '',
            'error' => $errno !== 0 ? ($err ?: 'HTTP transport error') : null,
            'timed_out' => $errno === CURLE_OPERATION_TIMEDOUT,
        ];
    }
}
