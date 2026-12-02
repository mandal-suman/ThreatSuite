<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Audit;

final class AuditRedactor
{
    private const SENSITIVE_KEYS = [
        'password', 'password_hash', 'new_password', 'current_password',
        'secret', 'totp_secret', 'token', 'csrf', 'api_key', 'apikey',
        'authorization', 'cookie', 'session_id', 'session_token', 'raw_body',
        'encryption_key', 'private_key', 'credential',
    ];

    /** @param array<string, mixed>|null $payload
     *  @return array<string, mixed>|null
     */
    public static function redact(?array $payload): ?array
    {
        if ($payload === null) {
            return null;
        }
        $clean = [];
        foreach ($payload as $key => $value) {
            $keyStr = (string) $key;
            if (self::isSensitiveKey($keyStr)) {
                $clean[$keyStr] = '[REDACTED]';
                continue;
            }
            if (is_array($value)) {
                $clean[$keyStr] = self::redact($value);
            } elseif (is_string($value)) {
                $clean[$keyStr] = self::redactString($value);
            } else {
                $clean[$keyStr] = $value;
            }
        }
        return $clean;
    }

    public static function isSensitiveKey(string $key): bool
    {
        $lower = strtolower($key);
        foreach (self::SENSITIVE_KEYS as $needle) {
            if (str_contains($lower, $needle)) {
                return true;
            }
        }
        return false;
    }

    public static function redactString(string $value): string
    {
        // Mask sensitive query parameters inside URLs
        $masked = preg_replace(
            '/([?&](?:token|key|api_key|secret|password|sig|signature|access_token|auth)=)([^&#\s]+)/i',
            '$1[REDACTED]',
            $value
        );
        return mb_substr($masked ?? $value, 0, 2000);
    }

    public static function safeCsvCell(mixed $value): string
    {
        $str = (string) ($value ?? '');
        if ($str !== '' && in_array($str[0], ['=', '+', '-', '@', "\t", "\r"], true)) {
            return "'" . $str;
        }
        return $str;
    }
}
