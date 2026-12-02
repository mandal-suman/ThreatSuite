<?php

declare(strict_types=1);

namespace ThreatSuite\Core;

use ThreatSuite\Core\Exceptions\AuthorizationException;

final class CsrfProtection
{
    private const SESSION_KEY = '_ts_csrf_token';

    public function token(): string
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            throw new \RuntimeException('Session must be active before generating a CSRF token.');
        }

        $token = $_SESSION[self::SESSION_KEY] ?? null;
        if (!is_string($token) || strlen($token) !== 64) {
            $token = bin2hex(random_bytes(32));
            $_SESSION[self::SESSION_KEY] = $token;
        }
        return $token;
    }

    public function rotate(): string
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            $_SESSION[self::SESSION_KEY] = bin2hex(random_bytes(32));
            return $_SESSION[self::SESSION_KEY];
        }
        return bin2hex(random_bytes(32));
    }

    public function verifyRequest(Request $request): void
    {
        if (in_array($request->method(), ['GET', 'HEAD', 'OPTIONS'], true)) {
            return;
        }

        $submitted = $request->post('_csrf_token') ?? $request->header('X-CSRF-Token');
        if (!is_string($submitted) || !$this->verifyToken($submitted)) {
            throw new AuthorizationException('Invalid or missing CSRF security token. Please refresh and try again.', 'CSRF_FAILED');
        }
    }

    public function verifyToken(string $submitted): bool
    {
        $expected = $_SESSION[self::SESSION_KEY] ?? '';
        return is_string($expected) && strlen($expected) === 64 && hash_equals($expected, $submitted);
    }
}
