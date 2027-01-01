<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\IOCVault\IocNormalizer;
use ThreatSuite\Modules\IOCVault\IocRepository;
use ThreatSuite\Modules\Providers\EnrichmentService;
use ThreatSuite\Modules\Providers\ProviderRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

class ThreatEnrichmentService
{
    public function __construct(
        private readonly Database $db,
        private readonly SubmissionRepository $submissions,
        private readonly IocRepository $iocRepo,
        private readonly ProviderRepository $providerRepo,
        private readonly EnrichmentService $enrichmentService,
        private readonly CaseService $caseService,
        private readonly RbacService $rbac
    ) {
    }

    /**
     * Check local IOCVault matches across all extracted indicators without calling external providers.
     *
     * @param array<string, mixed> $bundle
     * @return list<array<string, mixed>>
     */
    public function matchLocalIocVault(int $organizationId, array $bundle): array
    {
        $candidates = [];
        foreach ($bundle['urls'] ?? [] as $u) {
            $candidates[] = ['type' => 'url', 'val' => (string) $u['normalized_url'], 'loc' => 'URL'];
            if (!empty($u['host']) && empty($u['is_ip_literal'])) {
                $candidates[] = ['type' => 'domain', 'val' => strtolower((string) $u['host']), 'loc' => 'URL host'];
            }
        }
        foreach ($bundle['hops'] ?? [] as $h) {
            if (!empty($h['sending_ip'])) {
                $ip = (string) $h['sending_ip'];
                $candidates[] = ['type' => str_contains($ip, ':') ? 'ipv6' : 'ipv4', 'val' => strtolower($ip), 'loc' => 'Received #' . $h['hop_index']];
            }
        }
        foreach ($bundle['attachments'] ?? [] as $att) {
            $candidates[] = ['type' => 'sha256', 'val' => (string) $att['sha256_hash'], 'loc' => 'Attachment: ' . $att['filename']];
        }

        $matches = [];
        $seen = [];
        foreach ($candidates as $c) {
            $k = $c['type'] . '|' . $c['val'];
            if (isset($seen[$k])) {
                continue;
            }
            $seen[$k] = true;
            $ioc = $this->iocRepo->findByTypeAndNormalized($organizationId, $c['type'], $c['val']);
            if ($ioc !== null) {
                $ioc['matched_location'] = $c['loc'];
                $matches[] = $ioc;
            }
        }
        return $matches;
    }

    /**
     * Run explicit analyst-confirmed external lookup for a single indicator extracted from an EnvelopeX submission.
     */
    public function enrichSubmissionIndicator(
        AuthContext $ctx,
        string $submissionUid,
        string $providerKey,
        string $indicatorType,
        string $rawValue,
        string $sourceLocation,
        bool $explicitConfirmation,
        Request $request
    ): void {
        $orgId = (int) $ctx->organizationId;
        $sub = $this->submissions->findByUidForOrg($submissionUid, $orgId);
        if ($sub === null) {
            throw new ValidationException('EnvelopeX submission not found.');
        }

        $this->caseService->getAuthorizedCase($ctx, (int) $sub['case_id'], $request);
        $this->rbac->requirePermission($ctx, 'enrichment.run', $request, 'envelopex_submission', $submissionUid, (int) $sub['case_id']);

        $providerKey = strtolower(trim($providerKey));
        $norm = IocNormalizer::normalize($indicatorType, $rawValue);
        $now = gmdate('Y-m-d H:i:s');

        try {
            $res = $this->enrichmentService->enrich(
                $ctx,
                $providerKey,
                $norm['type'],
                $norm['normalized'],
                $explicitConfirmation,
                (int) $sub['case_id'],
                $request
            );

            // Map extended provider contract statuses cleanly into email_enrichment_results ENUM
            $dbStatus = match ($res->status) {
                'match', 'success' => 'success',
                'not_found', 'no_match' => 'no_match',
                'blocked_sensitive', 'disabled', 'unsupported' => 'blocked',
                'partial' => 'partial',
                'rate_limited' => 'rate_limited',
                'timeout' => 'timeout',
                default => 'error',
            };
            $summary = (string) ($res->providerResult ?? ($res->error?->safeMessage ?? 'Lookup completed'));
            if ($res->attributionText !== null && $res->attributionText !== '') {
                $summary .= ' | ' . $res->attributionText;
            }
            $conf = $res->providerConfidence;
            $sev = 'informational';
            $meta = $res->responseSummary;
            $meta['normalized_status'] = $res->status;
            $meta['is_historical'] = $res->isHistorical;
            if ($res->attributionText !== null) {
                $meta['attribution'] = $res->attributionText;
            }

            $this->db->execute(
                'INSERT INTO email_enrichment_results (
                    organization_id, submission_id, indicator_type, normalized_value, source_location,
                    provider_key, status, summary_text, confidence, severity, raw_metadata_json, queried_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $orgId,
                    (int) $sub['id'],
                    $norm['type'],
                    $norm['normalized'],
                    mb_substr($sourceLocation, 0, 64),
                    $providerKey,
                    $dbStatus,
                    mb_substr($summary, 0, 500),
                    $conf,
                    $sev,
                    json_encode($meta, JSON_UNESCAPED_SLASHES),
                    $now,
                ]
            );
            $this->submissions->recordEvent($orgId, (int) $sub['id'], $ctx->userId, 'envelopex.enriched', "External lookup ({$providerKey}) for {$norm['type']} returned {$res->status}");
        } catch (ValidationException $e) {
            $this->db->execute(
                'INSERT INTO email_enrichment_results (
                    organization_id, submission_id, indicator_type, normalized_value, source_location,
                    provider_key, status, summary_text, confidence, severity, queried_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)',
                [
                    $orgId,
                    (int) $sub['id'],
                    $norm['type'],
                    $norm['normalized'],
                    mb_substr($sourceLocation, 0, 64),
                    $providerKey,
                    'blocked',
                    mb_substr($e->getMessage(), 0, 500),
                    'informational',
                    $now,
                ]
            );
            throw $e;
        }
    }

    /** @return list<array<string, mixed>> */
    public function listEnabledProvidersForOrg(int $organizationId): array
    {
        return array_values(array_filter(
            $this->providerRepo->listForOrg($organizationId),
            static fn (array $p): bool => (int) ($p['enabled'] ?? 0) === 1
                && (($p['lifecycle_state'] ?? 'active') === 'active')
        ));
    }
}
