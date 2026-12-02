<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Contracts\IocSightingDto;

class IndicatorExtractionService
{
    /**
     * Collect deduplicated canonical IOC sightings for Case Correlation & optional IOCVault promotion.
     *
     * @param array<string, mixed> $identity
     * @param list<array{ip: string, is_private_or_reserved: bool, source: string}> $smtpIps
     * @param list<string> $xHeaderIps
     * @param list<array<string, mixed>> $urls
     * @param list<array<string, mixed>> $attachments
     * @return list<IocSightingDto>
     */
    public function extractSightings(
        int $orgId,
        int $caseId,
        int $artifactId,
        array $identity,
        array $smtpIps,
        array $xHeaderIps,
        array $urls,
        array $attachments
    ): array {
        $now = gmdate('Y-m-d H:i:s');
        $sightings = [];
        $seen = [];

        $add = static function (string $type, string $orig, string $norm, string $ctx) use (&$sightings, &$seen, $orgId, $caseId, $artifactId, $now): void {
            if ($orig === '' || $norm === '') {
                return;
            }
            $k = $type . '|' . $norm . '|' . $ctx;
            if (isset($seen[$k])) {
                return;
            }
            $seen[$k] = true;
            $sightings[] = new IocSightingDto($orgId, $caseId, $artifactId, 'envelopex', $type, $orig, $norm, $ctx, $now);
        };

        foreach (['from' => 'From', 'reply_to' => 'Reply-To', 'return_path' => 'Return-Path', 'sender' => 'Sender'] as $key => $label) {
            $item = $identity[$key] ?? [];
            if (!empty($item['email'])) {
                $add('email', $item['email'], strtolower($item['email']), "{$label} address");
            }
            if (!empty($item['domain'])) {
                $add('domain', $item['domain'], strtolower($item['domain']), "{$label} domain");
            }
        }

        foreach ($smtpIps as $ipInfo) {
            $ip = (string) $ipInfo['ip'];
            $add(str_contains($ip, ':') ? 'ipv6' : 'ipv4', $ip, strtolower($ip), (string) $ipInfo['source']);
        }
        foreach ($xHeaderIps as $xip) {
            $add(str_contains($xip, ':') ? 'ipv6' : 'ipv4', $xip, strtolower($xip), 'X-Originating-IP');
        }

        foreach ($urls as $u) {
            $add('url', (string) $u['original_url'], (string) $u['normalized_url'], (string) ($u['extracted_from'] ?? 'message URL'));
            $host = (string) ($u['host'] ?? '');
            if ($host !== '' && empty($u['is_ip_literal'])) {
                $add('domain', $host, strtolower($host), 'Extracted URL host');
            } elseif ($host !== '' && !empty($u['is_ip_literal'])) {
                $cleanIp = trim($host, '[]');
                $add(str_contains($cleanIp, ':') ? 'ipv6' : 'ipv4', $cleanIp, strtolower($cleanIp), 'URL IP-literal host');
            }
        }

        foreach ($attachments as $att) {
            $fn = (string) $att['filename'];
            if (!empty($att['sha256'])) {
                $add('sha256', (string) $att['sha256'], strtolower((string) $att['sha256']), "Attachment: {$fn}");
            }
            if (!empty($att['md5'])) {
                $add('md5', (string) $att['md5'], strtolower((string) $att['md5']), "Attachment: {$fn}");
            }
            if (!empty($att['sha1'])) {
                $add('sha1', (string) $att['sha1'], strtolower((string) $att['sha1']), "Attachment: {$fn}");
            }
            foreach ($att['static_analysis']['extracted_iocs']['urls'] ?? [] as $embeddedUrl) {
                $add('url', $embeddedUrl, $embeddedUrl, "Attachment embedded URL ({$fn})");
            }
            foreach ($att['static_analysis']['extracted_iocs']['ips'] ?? [] as $embeddedIp) {
                $add(str_contains($embeddedIp, ':') ? 'ipv6' : 'ipv4', $embeddedIp, strtolower($embeddedIp), "Attachment embedded IP ({$fn})");
            }
        }

        return $sightings;
    }
}
