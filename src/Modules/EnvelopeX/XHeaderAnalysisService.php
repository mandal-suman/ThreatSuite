<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Modules\IOCVault\IocNormalizer;

class XHeaderAnalysisService
{
    /**
     * Classify X-Headers using the maintainable XHeaderRegistry and flag suspicious values without discarding unknown headers.
     *
     * @param list<array{order: int, name: string, name_lower: string, raw_value: string, decoded_value: string, is_malformed: bool}> $headers
     * @return array{
     *   annotated_headers: list<array<string, mixed>>,
     *   extracted_ips: list<string>,
     *   findings: list<array<string, mixed>>
     * }
     */
    public function analyze(array $headers): array
    {
        $annotated = [];
        $extractedIps = [];
        $findings = [];

        foreach ($headers as $h) {
            $lower = $h['name_lower'];
            $isX = str_starts_with($lower, 'x-');
            $xCategory = null;
            $providerHint = null;
            $isSuspicious = false;
            $suspicionReason = null;
            $val = $h['decoded_value'] !== '' ? $h['decoded_value'] : $h['raw_value'];

            if ($isX) {
                $def = XHeaderRegistry::matchHeader($lower);
                $xCategory = $def['category'] ?? 'custom_unclassified';
                $providerHint = $def['provider'] ?? 'Unknown / Custom';

                if ($lower === 'x-originating-ip') {
                    if (preg_match('/([0-9a-fA-F:.]+)/', trim($val, "[] \t"), $mi) === 1 && filter_var($mi[1], FILTER_VALIDATE_IP) !== false) {
                        $extractedIps[] = strtolower($mi[1]);
                        if (!IocNormalizer::isPrivateOrReservedIp($mi[1])) {
                            $isSuspicious = true;
                            $suspicionReason = "Public X-Originating-IP {$mi[1]} disclosed in header; inspect geolocation and reputation.";
                        }
                    }
                } elseif ($lower === 'x-spam-flag' && preg_match('/\bYES\b/i', $val) === 1) {
                    $isSuspicious = true;
                    $suspicionReason = 'Upstream spam gateway flagged message as spam (X-Spam-Flag: YES).';
                    $findings[] = $this->makeFinding('xheader_spam_flag', 'Upstream gateway marked X-Spam-Flag: YES', $val, $h['name'], $suspicionReason, 'medium', 12);
                } elseif ($lower === 'x-spam-score' && is_numeric(trim($val)) && (float) trim($val) >= 5.0) {
                    $isSuspicious = true;
                    $suspicionReason = "Elevated X-Spam-Score ({$val}).";
                    $findings[] = $this->makeFinding('xheader_spam_score', "Elevated X-Spam-Score ({$val})", $val, $h['name'], $suspicionReason, 'medium', 10);
                } elseif ($lower === 'x-mailer' && preg_match('/\b(phpmailer|python|curl|swiftmailer|massmail|kingmailer|gophish)\b/i', $val) === 1) {
                    $isSuspicious = true;
                    $suspicionReason = "Automated/scripted X-Mailer signature detected: {$val}.";
                    $findings[] = $this->makeFinding('xheader_scripted_mailer', "Scripted or phishing tool X-Mailer signature ({$val})", $val, $h['name'], $suspicionReason, 'medium', 14);
                } elseif ($lower === 'x-php-originating-script') {
                    $isSuspicious = true;
                    $suspicionReason = "PHP mail() originating script path detected ({$val}); possible compromised web host.";
                    $findings[] = $this->makeFinding('xheader_php_script', 'Email emitted by PHP script (X-PHP-Originating-Script)', $val, $h['name'], $suspicionReason, 'high', 18);
                } elseif ($lower === 'x-microsoft-antispam' && preg_match('/PCL:(\d+)/i', $val, $mp) === 1 && (int) $mp[1] >= 4) {
                    $isSuspicious = true;
                    $suspicionReason = "Microsoft Phishing Confidence Level (PCL:{$mp[1]}) indicates elevated phishing likelihood.";
                    $findings[] = $this->makeFinding('xheader_ms_pcl', "Microsoft Antispam PCL:{$mp[1]}", $val, $h['name'], $suspicionReason, 'high', 18);
                }
            }

            $h['is_x_header'] = $isX;
            $h['x_category'] = $xCategory;
            $h['provider_hint'] = $providerHint;
            $h['is_suspicious'] = $isSuspicious;
            $h['suspicion_reason'] = $suspicionReason;
            $annotated[] = $h;
        }

        return [
            'annotated_headers' => $annotated,
            'extracted_ips' => array_values(array_unique($extractedIps)),
            'findings' => $findings,
        ];
    }

    /** @return array<string, mixed> */
    private function makeFinding(string $code, string $title, string $observed, string $headerName, string $explanation, string $severity, int $points): array
    {
        return [
            'category' => 'x_header',
            'code' => $code,
            'title' => $title,
            'observed_value' => $observed,
            'normalized_value' => strtolower($observed),
            'source_location' => $headerName,
            'technical_result' => $title,
            'severity' => $severity,
            'confidence' => 70,
            'evidence_ref' => $headerName,
            'explanation' => $explanation,
            'risk_points' => $points,
            'analyzer_version' => EmailParserService::VERSION,
        ];
    }
}
