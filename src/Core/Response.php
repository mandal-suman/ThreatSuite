<?php

declare(strict_types=1);

namespace ThreatSuite\Core;

final class Response
{
    /** @var array<string, string> */
    private array $headers = [];

    public function __construct(
        private string $body = '',
        private int $status = 200,
        private ?string $filePath = null
    ) {
    }

    public static function html(string $html, int $status = 200): self
    {
        return (new self($html, $status))
            ->withHeader('Content-Type', 'text/html; charset=UTF-8');
    }

    /** @param array<string, mixed> $data */
    public static function json(array $data, int $status = 200): self
    {
        $json = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        return (new self($json, $status))
            ->withHeader('Content-Type', 'application/json; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    }

    public static function redirect(string $url, int $status = 302): self
    {
        return (new self('', $status))->withHeader('Location', $url);
    }

    public static function download(string $filePath, string $safeFilename, string $mimeType = 'application/octet-stream'): self
    {
        $asciiName = preg_replace('/[^A-Za-z0-9._-]/', '_', $safeFilename) ?: 'evidence.bin';
        $encodedName = rawurlencode($safeFilename);
        return (new self('', 200, $filePath))
            ->withHeader('Content-Type', $mimeType)
            ->withHeader('Content-Disposition', sprintf('attachment; filename="%s"; filename*=UTF-8\'\'%s', $asciiName, $encodedName))
            ->withHeader('Content-Length', (string) filesize($filePath))
            ->withHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    }

    public static function textDownload(string $content, string $safeFilename, string $contentType = 'text/plain; charset=UTF-8'): self
    {
        $asciiName = preg_replace('/[^A-Za-z0-9._-]/', '_', $safeFilename) ?: 'export.txt';
        return (new self($content, 200))
            ->withHeader('Content-Type', $contentType)
            ->withHeader('Content-Disposition', sprintf('attachment; filename="%s"', $asciiName))
            ->withHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    }

    public function withHeader(string $name, string $value): self
    {
        $clone = clone $this;
        $clone->headers[$name] = $value;
        return $clone;
    }

    public function status(): int
    {
        return $this->status;
    }

    public function body(): string
    {
        return $this->body;
    }

    /** @return array<string, string> */
    public function headers(): array
    {
        return $this->headers;
    }

    public function send(string $cspPolicy, bool $isHttps = false): void
    {
        http_response_code($this->status);

        $securityHeaders = [
            'Content-Security-Policy' => $cspPolicy,
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'DENY',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'Permissions-Policy' => 'geolocation=(), microphone=(), camera=()',
            'X-Permitted-Cross-Domain-Policies' => 'none',
        ];

        if ($isHttps) {
            $securityHeaders['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
        }

        foreach (array_merge($securityHeaders, $this->headers) as $name => $value) {
            header($name . ': ' . str_replace(["\r", "\n"], '', $value));
        }

        if ($this->filePath !== null) {
            $handle = fopen($this->filePath, 'rb');
            if ($handle !== false) {
                while (!feof($handle)) {
                    echo fread($handle, 65536);
                }
                fclose($handle);
            }
            return;
        }

        echo $this->body;
    }
}
