<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Reports;

final class ReportRedactor
{
    /** @param array<string, bool> $profile */
    public static function redactText(string $text, array $profile): string
    {
        $out = $text;
        if (!empty($profile['redact_emails'])) {
            $out = preg_replace('/([A-Za-z0-9._%+\-]{1,64})@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})/', '[EMAIL_REDACTED]@$2', $out) ?? $out;
        }
        if (!empty($profile['redact_ips'])) {
            $out = preg_replace('/\b(?:\d{1,3}\.){3}\d{1,3}\b/', '[IP_REDACTED]', $out) ?? $out;
        }
        if (!empty($profile['redact_url_queries'])) {
            $out = preg_replace('#(https?://[^\s\?]+)\?[^\s<>"\']+#i', '$1?[QUERY_REDACTED]', $out) ?? $out;
        }
        return $out;
    }
}
