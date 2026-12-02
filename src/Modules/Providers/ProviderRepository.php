<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Core\Database;
use ThreatSuite\Modules\Audit\AuditService;

class ProviderRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    public function ensureDefaultsForOrg(int $organizationId): void
    {
        $now = gmdate('Y-m-d H:i:s');
        foreach (ProviderRegistry::definitions() as $key => $def) {
            $existing = $this->findForOrg($organizationId, $key);
            if ($existing !== null) {
                continue;
            }
            $this->db->execute(
                'INSERT INTO external_providers (
                    organization_id, provider_key, display_name, enabled, requires_api_key,
                    credential_status, terms_profile, visibility_default, cache_ttl_seconds,
                    daily_quota_limit, quota_used_today, quota_reset_date, updated_at
                ) VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 0, ?, ?)',
                [
                    $organizationId,
                    $key,
                    $def['display_name'],
                    $def['requires_api_key'] ? 1 : 0,
                    $def['requires_api_key'] ? 'not_configured' : 'configured',
                    $def['terms_profile'],
                    $def['visibility_default'],
                    $def['default_cache_ttl'],
                    $def['default_daily_quota'],
                    gmdate('Y-m-d'),
                    $now,
                ]
            );
        }
    }

    /** @return list<array<string, mixed>> */
    public function listForOrg(int $organizationId): array
    {
        $this->ensureDefaultsForOrg($organizationId);
        return $this->db->fetchAll(
            'SELECT id, organization_id, provider_key, display_name, enabled, requires_api_key,
                    credential_status, terms_profile, visibility_default, cache_ttl_seconds,
                    daily_quota_limit, quota_used_today, quota_reset_date, circuit_failures,
                    circuit_open_until, last_success_at, last_error_at, last_error_class, updated_at
             FROM external_providers
             WHERE organization_id = ?
             ORDER BY display_name ASC',
            [$organizationId]
        );
    }

    /** @return array<string, mixed>|null */
    public function findForOrg(int $organizationId, string $providerKey): ?array
    {
        return $this->db->fetchOne(
            'SELECT * FROM external_providers WHERE organization_id = ? AND provider_key = ? LIMIT 1',
            [$organizationId, $providerKey]
        );
    }

    public function updateConfig(
        int $organizationId,
        string $providerKey,
        bool $enabled,
        ?string $encryptedCredential,
        ?string $credentialStatus,
        int $cacheTtlSeconds,
        int $dailyQuotaLimit,
        int $actorUserId
    ): void {
        $now = gmdate('Y-m-d H:i:s');
        if ($encryptedCredential !== null) {
            $this->db->execute(
                'UPDATE external_providers SET
                    enabled = ?, credential_encrypted = ?, credential_status = ?,
                    cache_ttl_seconds = ?, daily_quota_limit = ?, updated_by = ?, updated_at = ?
                 WHERE organization_id = ? AND provider_key = ?',
                [$enabled ? 1 : 0, $encryptedCredential, $credentialStatus ?? 'configured', $cacheTtlSeconds, $dailyQuotaLimit, $actorUserId, $now, $organizationId, $providerKey]
            );
        } else {
            $this->db->execute(
                'UPDATE external_providers SET
                    enabled = ?, cache_ttl_seconds = ?, daily_quota_limit = ?, updated_by = ?, updated_at = ?
                 WHERE organization_id = ? AND provider_key = ?',
                [$enabled ? 1 : 0, $cacheTtlSeconds, $dailyQuotaLimit, $actorUserId, $now, $organizationId, $providerKey]
            );
        }
    }

    public function revokeCredential(int $organizationId, string $providerKey, int $actorUserId): void
    {
        $this->db->execute(
            "UPDATE external_providers SET enabled = 0, credential_encrypted = NULL, credential_status = 'not_configured', updated_by = ?, updated_at = ?
             WHERE organization_id = ? AND provider_key = ?",
            [$actorUserId, gmdate('Y-m-d H:i:s'), $organizationId, $providerKey]
        );
    }

    public function consumeQuotaAndResetIfNeeded(int $organizationId, string $providerKey): array
    {
        $today = gmdate('Y-m-d');
        $row = $this->findForOrg($organizationId, $providerKey);
        if ($row === null) {
            return ['allowed' => false, 'used' => 0, 'limit' => 0];
        }
        $used = (string) $row['quota_reset_date'] === $today ? (int) $row['quota_used_today'] : 0;
        $limit = (int) $row['daily_quota_limit'];
        if ($used >= $limit) {
            return ['allowed' => false, 'used' => $used, 'limit' => $limit];
        }
        $this->db->execute(
            'UPDATE external_providers SET quota_used_today = ?, quota_reset_date = ? WHERE organization_id = ? AND provider_key = ?',
            [$used + 1, $today, $organizationId, $providerKey]
        );
        return ['allowed' => true, 'used' => $used + 1, 'limit' => $limit];
    }

    public function recordProviderSuccess(int $organizationId, string $providerKey): void
    {
        $this->db->execute(
            'UPDATE external_providers SET circuit_failures = 0, circuit_open_until = NULL, last_success_at = ?
             WHERE organization_id = ? AND provider_key = ?',
            [gmdate('Y-m-d H:i:s'), $organizationId, $providerKey]
        );
    }

    public function recordProviderFailure(int $organizationId, string $providerKey, string $errorClass): void
    {
        $row = $this->findForOrg($organizationId, $providerKey);
        $failures = $row !== null ? ((int) $row['circuit_failures']) + 1 : 1;
        $openUntil = $failures >= 3 ? gmdate('Y-m-d H:i:s', time() + 300) : null;
        $this->db->execute(
            'UPDATE external_providers SET circuit_failures = ?, circuit_open_until = ?, last_error_at = ?, last_error_class = ?
             WHERE organization_id = ? AND provider_key = ?',
            [$failures, $openUntil, gmdate('Y-m-d H:i:s'), $errorClass, $organizationId, $providerKey]
        );
    }

    /** @return array<string, mixed>|null */
    public function findFreshCached(int $organizationId, string $providerKey, string $indicatorType, string $normalizedValue): ?array
    {
        return $this->db->fetchOne(
            "SELECT * FROM external_enrichments
             WHERE organization_id = ? AND provider_key = ? AND indicator_type = ? AND indicator_normalized = ?
               AND status IN ('success', 'no_match') AND expires_at > ?
             ORDER BY completed_at DESC LIMIT 1",
            [$organizationId, $providerKey, $indicatorType, $normalizedValue, gmdate('Y-m-d H:i:s')]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listForIndicator(int $organizationId, string $indicatorType, string $normalizedValue, int $limit = 20): array
    {
        return $this->db->fetchAll(
            'SELECT e.*, u.full_name AS requested_by_name
             FROM external_enrichments e
             LEFT JOIN users u ON u.id = e.requested_by
             WHERE e.organization_id = ? AND e.indicator_type = ? AND e.indicator_normalized = ?
             ORDER BY e.requested_at DESC LIMIT ?',
            [$organizationId, $indicatorType, $normalizedValue, $limit]
        );
    }

    public function saveEnrichment(NormalizedEnrichmentResult $res, ?int $caseId, int $actorUserId, string $requestedAt): string
    {
        $uid = AuditService::uuidV4();
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'INSERT INTO external_enrichments (
                enrichment_uid, organization_id, case_id, provider_key, indicator_type, indicator_normalized,
                query_type, status, provider_result, provider_confidence, provider_reference,
                response_summary_json, raw_response_hash, visibility, quota_remaining, terms_profile,
                error_class, error_message, requested_by, requested_at, completed_at, fetched_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $uid,
                $res->organizationId,
                $caseId,
                $res->providerKey,
                $res->indicatorType,
                mb_substr($res->indicatorNormalized, 0, 768),
                $res->queryType,
                $res->status,
                $res->providerResult,
                $res->providerConfidence,
                $res->providerReference,
                json_encode($res->responseSummary, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                $res->rawResponseRef,
                $res->visibility,
                $res->quotaRemaining,
                $res->termsProfile,
                $res->error?->errorClass,
                $res->error?->safeMessage,
                $actorUserId,
                $requestedAt,
                $now,
                $res->fetchedAtUtc ?? $now,
                $res->expiresAtUtc,
            ]
        );
        return $uid;
    }
}
