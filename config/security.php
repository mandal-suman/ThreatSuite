<?php

declare(strict_types=1);

return [
    'session' => [
        'cookie_name' => 'TS_SESSION',
        'cookie_secure' => filter_var($_ENV['SESSION_COOKIE_SECURE'] ?? 'false', FILTER_VALIDATE_BOOLEAN),
        'cookie_samesite' => $_ENV['SESSION_COOKIE_SAMESITE'] ?? 'Lax',
        'idle_minutes' => (int) ($_ENV['SESSION_IDLE_MINUTES'] ?? 30),
        'absolute_hours' => (int) ($_ENV['SESSION_ABSOLUTE_HOURS'] ?? 12),
    ],
    'password' => [
        'min_length' => 12,
        'max_length' => 128,
        'require_mixed_classes' => true,
        'blocked_common' => [
            'password1234', '123456789012', 'qwertyuiop12', 'threatsuite1',
            'admin1234567', 'letmein12345', 'welcome12345', 'changeme1234',
        ],
    ],
    'throttling' => [
        'max_attempts' => 5,
        'window_minutes' => 15,
        'lock_minutes' => 15,
    ],
    'tokens' => [
        'invite_ttl_hours' => 48,
        'reset_ttl_minutes' => 30,
    ],
    'evidence' => [
        'allowed_extensions' => ['eml', 'log', 'txt', 'csv', 'json'],
        'allowed_mime_types' => [
            'text/plain',
            'message/rfc822',
            'text/csv',
            'application/csv',
            'application/json',
            'text/json',
            'application/octet-stream', // only allowed when extension is .eml/.log and signature check passes
        ],
        'max_preview_bytes' => 262144, // 256 KB safe text preview cap
    ],
    'org_logo' => [
        'max_bytes' => 1048576, // 1 MB
        'allowed_mime_types' => ['image/png', 'image/jpeg', 'image/webp'],
        'max_width' => 1024,
        'max_height' => 1024,
    ],
    'csp' => "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
];
