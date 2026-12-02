<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

final class XHeaderRegistry
{
    /**
     * Data-driven registry mapping recognized X-Headers and patterns to functional category, provider hint, and review cues.
     *
     * @return list<array{prefix: string, category: string, provider: string, description: string}>
     */
    public static function definitions(): array
    {
        return [
            ['prefix' => 'x-originating-ip', 'category' => 'origin_network', 'provider' => 'MTA / Webmail', 'description' => 'Client IP reported by submission/webmail server; inspect whether public or private.'],
            ['prefix' => 'x-mailer', 'category' => 'client_agent', 'provider' => 'Sending MUA/Library', 'description' => 'Sending client or script library signature (e.g. PHPMailer, Python, Outlook).'],
            ['prefix' => 'x-spam-flag', 'category' => 'spam_verdict', 'provider' => 'SpamAssassin / Gateway', 'description' => 'Boolean spam threshold classification flag.'],
            ['prefix' => 'x-spam-status', 'category' => 'spam_verdict', 'provider' => 'SpamAssassin / Gateway', 'description' => 'Detailed spam rule score breakdown.'],
            ['prefix' => 'x-spam-score', 'category' => 'spam_verdict', 'provider' => 'Mail Gateway', 'description' => 'Numeric spam score reported by upstream filter.'],
            ['prefix' => 'x-ms-exchange-', 'category' => 'microsoft_infra', 'provider' => 'Microsoft Exchange / M365', 'description' => 'Microsoft Exchange transport and cross-tenant routing metadata.'],
            ['prefix' => 'x-microsoft-antispam', 'category' => 'microsoft_security', 'provider' => 'Microsoft Defender / EOP', 'description' => 'BCL (Bulk Complaint Level), PCL (Phishing Confidence Level), and SCL telemetry.'],
            ['prefix' => 'x-forefront-antispam-report', 'category' => 'microsoft_security', 'provider' => 'Microsoft EOP', 'description' => 'EOP connecting IP (CIP), country (CTRY), SPF/SCL/action diagnostic string.'],
            ['prefix' => 'x-google-dkim-signature', 'category' => 'google_infra', 'provider' => 'Google Workspace / Gmail', 'description' => 'Google infrastructure DKIM transit signature.'],
            ['prefix' => 'x-gm-message-state', 'category' => 'google_infra', 'provider' => 'Google Workspace / Gmail', 'description' => 'Gmail internal routing state token.'],
            ['prefix' => 'x-ses-', 'category' => 'esp_telemetry', 'provider' => 'Amazon SES', 'description' => 'Amazon Simple Email Service message metadata.'],
            ['prefix' => 'x-sg-', 'category' => 'esp_telemetry', 'provider' => 'SendGrid', 'description' => 'SendGrid outbound delivery metadata.'],
            ['prefix' => 'x-mailgun-', 'category' => 'esp_telemetry', 'provider' => 'Mailgun', 'description' => 'Mailgun outbound delivery metadata.'],
            ['prefix' => 'x-proofpoint-', 'category' => 'security_gateway', 'provider' => 'Proofpoint', 'description' => 'Proofpoint SEG filtering & URL rewrite metadata.'],
            ['prefix' => 'x-mimecast-', 'category' => 'security_gateway', 'provider' => 'Mimecast', 'description' => 'Mimecast SEG policy and attachment inspection metadata.'],
            ['prefix' => 'x-barracuda-', 'category' => 'security_gateway', 'provider' => 'Barracuda', 'description' => 'Barracuda Email Security Gateway score/telemetry.'],
            ['prefix' => 'x-php-originating-script', 'category' => 'origin_network', 'provider' => 'PHP mail()', 'description' => 'Compromised web server PHP script path emitting mail directly.'],
        ];
    }

    /** @return array{category: string, provider: string, description: string}|null */
    public static function matchHeader(string $headerNameLower): ?array
    {
        foreach (self::definitions() as $def) {
            if ($headerNameLower === $def['prefix'] || (str_ends_with($def['prefix'], '-') && str_starts_with($headerNameLower, $def['prefix']))) {
                return $def;
            }
        }
        return null;
    }
}
