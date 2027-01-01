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
            $lifecycle = (string) ($def['lifecycle_state'] ?? ProviderRegistry::LIFECYCLE_ACTIVE);
            $requiresKey = (bool) ($def['requires_api_key'] ?? false);
            $credStatus = $requiresKey ? 'not_configured' : 'configured';
            $this->db->execute(
                'INSERT INTO external_providers (
                    organization_id, provider_key, display_name, category, enabled, requires_api_key,
                    access_model, credential_status, terms_profile, commercial_status, lifecycle_state,
                    attribution_required, attribution_text, terms_url, documentation_url, terms_reviewed_at,
                    visibility_default, cache_ttl_seconds, negative_cache_ttl_seconds,
                    daily_quota_limit, vendor_quota_limit, internal_quota_limit,
                    quota_used_today, quota_reset_date, adapter_version, updated_at
                ) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)',
                [
                    $organizationId,
                    $key,
                    $def['display_name'],
                    $def['category'] ?? 'threat_intelligence',
                    $requiresKey ? 1 : 0,
                    $def['access_model'] ?? ($requiresKey ? 'free_api_key' : 'public_no_key'),
                    $credStatus,
                    $def['terms_profile'],
                    $def['commercial_status'] ?? 'conditional_review',
                    $lifecycle,
                    !empty($def['attribution_required']) ? 1 : 0,
                    $def['attribution_text'] ?? null,
                    $def['terms_url'] ?? null,
                    $def['documentation_url'] ?? ($def['docs_url'] ?? null),
                    !empty($def['terms_reviewed_at']) ? $def['terms_reviewed_at'] . ' 00:00:00' : null,
                    $def['visibility_default'],
                    $def['default_cache_ttl'],
                    $def['default_negative_cache_ttl'] ?? 3600,
                    $def['default_daily_quota'],
                    $def['vendor_quota_limit'] ?? null,
                    $def['default_daily_quota'],
                    gmdate('Y-m-d'),
                    $def['adapter_version'] ?? '2.0.0',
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
            'SELECT id, organization_id, provider_key, display_name, category, enabled, requires_api_key,
                    access_model, credential_status, terms_profile, commercial_status, lifecycle_state,
                    attribution_required, attribution_text, terms_url, documentation_url, terms_reviewed_at,
                    visibility_default, cache_ttl_seconds, negative_cache_ttl_seconds,
                    daily_quota_limit, vendor_quota_limit, internal_quota_limit,
                    observed_quota_limit, observed_quota_remaining, observed_quota_reset_at,
                    quota_used_today, quota_reset_date, adapter_version, circuit_failures,
                    circuit_open_until, last_success_at, last_error_at, last_error_class,
                    last_health_status, last_health_at, updated_at
             FROM external_providers
             WHERE organization_id = ?
             ORDER BY FIELD(lifecycle_state, \'active\', \'conditional\', \'deprecated\'), display_name ASC',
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
                    cache_ttl_seconds = ?, daily_quota_limit = ?, internal_quota_limit = ?,
                    updated_by = ?, updated_at = ?
                 WHERE organization_id = ? AND provider_key = ?',
                [$enabled ? 1 : 0, $encryptedCredential, $credentialStatus ?? 'configured', $cacheTtlSeconds, $dailyQuotaLimit, $dailyQuotaLimit, $actorUserId, $now, $organizationId, $providerKey]
            );
        } else {
            $this->db->execute(
                'UPDATE external_providers SET
                    enabled = ?, cache_ttl_seconds = ?, daily_quota_limit = ?, internal_quota_limit = ?,
                    updated_by = ?, updated_at = ?
                 WHERE organization_id = ? AND provider_key = ?',
                [$enabled ? 1 : 0, $cacheTtlSeconds, $dailyQuotaLimit, $dailyQuotaLimit, $actorUserId, $now, $organizationId, $providerKey]
            );
        }
    }

    public function recordTermsReview(int $organizationId, string $providerKey, int $actorUserId, string $commercialStatus = 'allowed_with_attribution'): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            "UPDATE external_providers SET
                lifecycle_state = 'active',
                commercial_status = ?,
                terms_reviewed_at = ?,
                terms_reviewed_by = ?,
                updated_by = ?,
                updated_at = ?
             WHERE organization_id = ? AND provider_key = ? AND lifecycle_state = 'conditional'",
            [$commercialStatus, $now, $actorUserId, $actorUserId, $now, $organizationId, $providerKey]
        );
    }

    public function revokeCredential(int $organizationId, string $providerKey, int $actorUserId): void
    {
        $this->db->execute(
            "UPDATE external_providers SET enabled = 0, credential_encrypted = NULL, credential_status = 'not_configured', updated_by = ?, updated_at = ?
             WHERE organization_id = ? AND provider_key = ?",
            [$actorUserId, gmdate('Y-m-d H:i:s'), $organizationId, $providerKey]
        );
    }

    /** @return array{allowed: bool, used: int, limit: int} */
    public function consumeQuotaAndResetIfNeeded(int $organizationId, string $providerKey): array
    {
        $today = gmdate('Y-m-d');
        $row = $this->findForOrg($organizationId, $providerKey);
        if ($row === null) {
            return ['allowed' => false, 'used' => 0, 'limit' => 0];
        }
        $used = (string) $row['quota_reset_date'] === $today ? (int) $row['quota_used_today'] : 0;
        $limit = (int) ($row['internal_quota_limit'] ?? $row['daily_quota_limit']);
        if ($limit <= 0 || $used >= $limit) {
            return ['allowed' => false, 'used' => $used, 'limit' => $limit];
        }
        $this->db->execute(
            'UPDATE external_providers SET quota_used_today = ?, quota_reset_date = ? WHERE organization_id = ? AND provider_key = ?',
            [$used + 1, $today, $organizationId, $providerKey]
        );
        return ['allowed' => true, 'used' => $used + 1, 'limit' => $limit];
    }

    public function recordObservedQuota(int $organizationId, string $providerKey, ?int $limit, ?int $remaining, ?int $resetAfterSeconds): void
    {
        if ($limit === null && $remaining === null && $resetAfterSeconds === null) {
            return;
        }
        $resetAt = $resetAfterSeconds !== null ? gmdate('Y-m-d H:i:s', time() + max(0, $resetAfterSeconds)) : null;
        $this->db->execute(
            'UPDATE external_providers SET observed_quota_limit = ?, observed_quota_remaining = ?, observed_quota_reset_at = ?
             WHERE organization_id = ? AND provider_key = ?',
            [$limit, $remaining, $resetAt, $organizationId, $providerKey]
        );
    }

    /** @return array{circuit_was_open: bool, opened_now: bool} */
    public function recordProviderSuccess(int $organizationId, string $providerKey, bool $isHealthCheck = false): array
    {
        $row = $this->findForOrg($organizationId, $providerKey);
        $wasOpen = $row !== null && !empty($row['circuit_open_until']);
        $now = gmdate('Y-m-d H:i:s');
        if ($isHealthCheck) {
            $this->db->execute(
                "UPDATE external_providers SET circuit_failures = 0, circuit_open_until = NULL, last_success_at = ?, last_health_status = 'healthy', last_health_at = ?
                 WHERE organization_id = ? AND provider_key = ?",
                [$now, $now, $organizationId, $providerKey]
            );
        } else {
            $this->db->execute(
                'UPDATE external_providers SET circuit_failures = 0, circuit_open_until = NULL, last_success_at = ?
                 WHERE organization_id = ? AND provider_key = ?',
                [$now, $organizationId, $providerKey]
            );
        }
        return ['circuit_was_open' => $wasOpen, 'opened_now' => false];
    }

    /** @return array{circuit_was_open: bool, opened_now: bool} */
    public function recordProviderFailure(int $organizationId, string $providerKey, string $errorClass, bool $isHealthCheck = false): array
    {
        $row = $this->findForOrg($organizationId, $providerKey);
        $wasOpen = $row !== null && !empty($row['circuit_open_until']);
        $failures = $row !== null ? ((int) $row['circuit_failures']) + 1 : 1;
        $openedNow = !$wasOpen && $failures >= 3;
        $openUntil = $failures >= 3 ? gmdate('Y-m-d H:i:s', time() + 300) : null;
        $now = gmdate('Y-m-d H:i:s');
        if ($isHealthCheck) {
            $this->db->execute(
                "UPDATE external_providers SET circuit_failures = ?, circuit_open_until = ?, last_error_at = ?, last_error_class = ?, last_health_status = 'unhealthy', last_health_at = ?
                 WHERE organization_id = ? AND provider_key = ?",
                [$failures, $openUntil, $now, $errorClass, $now, $organizationId, $providerKey]
            );
        } else {
            $this->db->execute(
                'UPDATE external_providers SET circuit_failures = ?, circuit_open_until = ?, last_error_at = ?, last_error_class = ?
                 WHERE organization_id = ? AND provider_key = ?',
                [$failures, $openUntil, $now, $errorClass, $organizationId, $providerKey]
            );
        }
        return ['circuit_was_open' => $wasOpen, 'opened_now' => $openedNow];
    }

    /** @return array<string, mixed>|null */
    public function findFreshCached(int $organizationId, string $providerKey, string $indicatorType, string $normalizedValue): ?array
    {
        return $this->db->fetchOne(
            "SELECT * FROM external_enrichments
             WHERE organization_id = ? AND provider_key = ? AND indicator_type = ? AND indicator_normalized = ?
               AND status IN ('success', 'no_match', 'match', 'not_found')
               AND is_historical = 0
               AND expires_at > ?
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
        $cacheKey = $res->cacheKey ?? NormalizedEnrichmentResult::buildCacheKey(
            $res->providerKey,
            $res->adapterVersion,
            $res->indicatorType,
            $res->indicatorNormalized
        );

        $this->db->execute(
            'INSERT INTO external_enrichments (
                enrichment_uid, organization_id, case_id, provider_key, adapter_version, indicator_type, indicator_normalized,
                query_type, status, provider_result, provider_confidence, provider_reference,
                response_summary_json, raw_response_hash, visibility, quota_remaining, terms_profile,
                attribution_text, terms_url, is_historical, confirmation_required, confirmed_by, cache_key,
                error_class, error_message, requested_by, requested_at, completed_at, fetched_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $uid,
                $res->organizationId,
                $caseId,
                $res->providerKey,
                $res->adapterVersion,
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
                $res->attributionText,
                $res->termsUrl,
                $res->isHistorical ? 1 : 0,
                $res->confirmationRequired ? 1 : 0,
                $res->confirmedBy ?? $actorUserId,
                $cacheKey,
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

    /** Check whether an organization has any approved active IP reputation source configured (returns false after AbuseIPDB retirement). */
    public function hasApprovedIpReputationProvider(int $organizationId): bool
    {
        $row = $this->db->fetchOne(
            "SELECT id FROM external_providers
             WHERE organization_id = ? AND category = 'ip_reputation'
               AND lifecycle_state = 'active' AND enabled = 1
             LIMIT 1",
            [$organizationId]
        );
        return $row !== null;
    }
}
