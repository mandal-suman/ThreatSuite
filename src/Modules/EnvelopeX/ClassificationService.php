<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Core\Database;

class ClassificationService
{
    public const VERDICTS = ['unknown', 'malicious', 'suspicious', 'benign', 'spam'];
    public const SEVERITIES = ['informational', 'low', 'medium', 'high', 'critical'];
    public const RESOLUTION_STATES = ['open', 'in_review', 'resolved', 'reopened'];

    /** @return array<string, string> */
    public static function defaultTaxonomy(): array
    {
        return [
            'credential_phishing' => 'Credential Phishing',
            'spear_phishing' => 'Spear Phishing',
            'whaling' => 'Whaling / Executive Impersonation',
            'business_email_compromise' => 'Business Email Compromise (BEC)',
            'malware_delivery' => 'Malware Delivery',
            'payment_fraud' => 'Payment / Invoice Fraud',
            'brand_impersonation' => 'Brand Impersonation',
            'account_compromise' => 'Account Compromise',
            'social_engineering' => 'Social Engineering',
            'other' => 'Other / Unclassified',
        ];
    }

    public function __construct(private readonly Database $db)
    {
    }

    /** @return list<array{code: string, label: string, description: ?string, is_system: int}> */
    public function listTaxonomyForOrg(int $organizationId): array
    {
        $rows = $this->db->fetchAll(
            'SELECT code, label, description, is_system FROM email_classification_taxonomy WHERE organization_id = ? ORDER BY label ASC',
            [$organizationId]
        );
        if ($rows !== []) {
            return $rows;
        }
        $out = [];
        foreach (self::defaultTaxonomy() as $code => $label) {
            $out[] = ['code' => $code, 'label' => $label, 'description' => null, 'is_system' => 1];
        }
        return $out;
    }

    public function ensureTaxonomySeeded(int $organizationId): void
    {
        $now = gmdate('Y-m-d H:i:s');
        foreach (self::defaultTaxonomy() as $code => $label) {
            $this->db->execute(
                'INSERT IGNORE INTO email_classification_taxonomy (organization_id, code, label, is_system, created_at) VALUES (?, ?, ?, 1, ?)',
                [$organizationId, $code, $label, $now]
            );
        }
    }

    public function addCustomTaxonomy(int $organizationId, string $code, string $label, string $description = ''): void
    {
        $this->ensureTaxonomySeeded($organizationId);
        $cleanCode = strtolower(preg_replace('/[^a-z0-9_]/i', '_', trim($code)) ?? '');
        $cleanCode = trim($cleanCode, '_');
        if ($cleanCode === '' || trim($label) === '') {
            throw new \ThreatSuite\Core\Exceptions\ValidationException('Classification code and label are required.');
        }
        $this->db->execute(
            'INSERT INTO email_classification_taxonomy (organization_id, code, label, description, is_system, created_at)
             VALUES (?, ?, ?, ?, 0, ?)
             ON DUPLICATE KEY UPDATE label = VALUES(label), description = VALUES(description)',
            [$organizationId, mb_substr($cleanCode, 0, 64), mb_substr(trim($label), 0, 120), $description !== '' ? mb_substr($description, 0, 255) : null, gmdate('Y-m-d H:i:s')]
        );
    }

    /**
     * Explainable risk assessment engine: calculates bounded 0–100 score strictly from categorized finding contributions.
     * Never overrides analyst verdict automatically.
     *
     * @param list<array<string, mixed>> $findings
     * @param list<array<string, mixed>> $enrichments
     * @return array{
     *   total_score: int,
     *   advisory_severity: string,
     *   breakdown: array<string, array{points: int, reasons: list<string>}>
     * }
     */
    public function assessExplainableRisk(array $findings, array $enrichments = []): array
    {
        $buckets = [
            'identity' => ['points' => 0, 'reasons' => []],
            'authentication' => ['points' => 0, 'reasons' => []],
            'smtp_trace' => ['points' => 0, 'reasons' => []],
            'x_header' => ['points' => 0, 'reasons' => []],
            'body_html' => ['points' => 0, 'reasons' => []],
            'url' => ['points' => 0, 'reasons' => []],
            'attachment' => ['points' => 0, 'reasons' => []],
            'reputation' => ['points' => 0, 'reasons' => []],
        ];

        foreach ($findings as $f) {
            $cat = (string) ($f['category'] ?? 'identity');
            if (!isset($buckets[$cat])) {
                $buckets[$cat] = ['points' => 0, 'reasons' => []];
            }
            $pts = max(0, (int) ($f['risk_points'] ?? 0));
            $buckets[$cat]['points'] += $pts;
            $buckets[$cat]['reasons'][] = (string) ($f['title'] ?? $f['code']) . ($pts > 0 ? " (+{$pts})" : '');
        }

        foreach ($enrichments as $e) {
            if (($e['status'] ?? '') === 'success') {
                $conf = (int) ($e['confidence'] ?? 0);
                $pts = $conf >= 75 ? 18 : ($conf >= 40 ? 10 : 5);
                $buckets['reputation']['points'] += $pts;
                $buckets['reputation']['reasons'][] = strtoupper((string) $e['provider_key']) . ': ' . (string) $e['summary_text'] . " (+{$pts})";
            }
        }

        $total = 0;
        foreach ($buckets as $b) {
            $total += $b['points'];
        }
        $total = min(100, $total);

        $advisorySeverity = match (true) {
            $total >= 75 => 'critical',
            $total >= 50 => 'high',
            $total >= 25 => 'medium',
            $total >= 10 => 'low',
            default => 'informational',
        };

        return [
            'total_score' => $total,
            'advisory_severity' => $advisorySeverity,
            'breakdown' => $buckets,
        ];
    }
}
