<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;
use ThreatSuite\Contracts\RelationshipDto;
use ThreatSuite\Core\Config;
use ThreatSuite\Core\Crypto;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\IOCVault\IocNormalizer;
use ThreatSuite\Modules\Providers\Adapters\AbuseIpDbAdapter;
use ThreatSuite\Modules\Providers\Adapters\CirclHashlookupAdapter;
use ThreatSuite\Modules\Providers\Adapters\DohAdapter;
use ThreatSuite\Modules\Providers\Adapters\FirstEpssAdapter;
use ThreatSuite\Modules\Providers\Adapters\HttpTransport;
use ThreatSuite\Modules\Providers\Adapters\IpInfoLiteAdapter;
use ThreatSuite\Modules\Providers\Adapters\MalwareBazaarAdapter;
use ThreatSuite\Modules\Providers\Adapters\NvdCveAdapter;
use ThreatSuite\Modules\Providers\Adapters\PhishTankAdapter;
use ThreatSuite\Modules\Providers\Adapters\ProviderRateLimiter;
use ThreatSuite\Modules\Providers\Adapters\RdapAdapter;
use ThreatSuite\Modules\Providers\Adapters\ThreatFoxAdapter;
use ThreatSuite\Modules\Providers\Adapters\UrlhausAdapter;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;
use ThreatSuite\Modules\Relationships\RelationshipService;
use ThreatSuite\Modules\URLScope\UrlLexicalAnalyzer;

class EnrichmentService
{
    /** @var array<string, ProviderAdapterInterface> */
    private array $adapters = [];

    public function __construct(
        private readonly ProviderRepository $repo,
        private readonly RbacService $rbac,
        private readonly AuditService $audit,
        private readonly Config $config,
        ?HttpTransport $transport = null,
        ?ProviderRateLimiter $rateLimiter = null,
        private readonly ?RelationshipService $relationships = null
    ) {
        $http = $transport ?? new HttpTransport();
        $limiter = $rateLimiter ?? new ProviderRateLimiter();

        // Active commercially usable / public protocol adapters
        $this->registerAdapter(new CirclHashlookupAdapter($http));
        $this->registerAdapter(new IpInfoLiteAdapter($http));
        $this->registerAdapter(new RdapAdapter($http, $limiter));
        $this->registerAdapter(new FirstEpssAdapter($http));
        $this->registerAdapter(new NvdCveAdapter($http, $limiter));
        $this->registerAdapter(new DohAdapter('google_doh', $http));
        $this->registerAdapter(new DohAdapter('cloudflare_doh', $http));

        // Conditional adapter (requires terms review approval + app_key)
        $this->registerAdapter(new PhishTankAdapter($http));

        // Deprecated adapters kept solely for historical deserialization (zero outbound calls)
        $this->registerAdapter(new AbuseIpDbAdapter());
        $this->registerAdapter(new UrlhausAdapter());
        $this->registerAdapter(new ThreatFoxAdapter());
        $this->registerAdapter(new MalwareBazaarAdapter());
    }

    public function registerAdapter(ProviderAdapterInterface $adapter): void
    {
        $this->adapters[$adapter->providerKey()] = $adapter;
    }

    public function getAdapter(string $providerKey): ?ProviderAdapterInterface
    {
        return $this->adapters[$providerKey] ?? null;
    }

    /**
     * Execute an explicit analyst-confirmed external enrichment lookup with lifecycle,
     * policy, quota, cache, and circuit-breaker controls.
     */
    public function enrich(
        AuthContext $ctx,
        string $providerKey,
        string $indicatorType,
        string $rawIndicator,
        bool $explicitConfirmation,
        ?int $caseId,
        Request $request
    ): NormalizedEnrichmentResult {
        $this->rbac->requirePermission($ctx, 'enrichment.run', $request, 'external_provider', $providerKey, $caseId);
        $orgId = (int) $ctx->organizationId;
        $now = gmdate('Y-m-d H:i:s');

        if (!$explicitConfirmation) {
            throw new ValidationException('External lookup requires explicit analyst confirmation and data-sharing acknowledgment.');
        }

        $adapter = $this->getAdapter($providerKey);
        if ($adapter === null) {
            throw new ValidationException("Unknown external provider '{$providerKey}'.");
        }

        // Hard fail-closed gate for deprecated providers (even if DB row were manually modified)
        if (ProviderRegistry::isDeprecated($providerKey)) {
            $this->auditBlocked($ctx, $providerKey, $indicatorType, $caseId, 'PROVIDER_DEPRECATED', $request);
            return new NormalizedEnrichmentResult(
                $orgId, $providerKey, $indicatorType, $rawIndicator, 'lookup',
                NormalizedEnrichmentResult::STATUS_DISABLED,
                providerResult: 'Historical — provider retired',
                termsProfile: 'deprecated_non_commercial',
                error: new ProviderError(ProviderError::DISABLED_PROVIDER, "Provider '{$providerKey}' is deprecated and retired from outbound lookups.", $now, false),
                adapterVersion: 'retired',
                isHistorical: true
            );
        }

        $this->repo->ensureDefaultsForOrg($orgId);
        $providerConfig = $this->repo->findForOrg($orgId, $providerKey);
        if ($providerConfig === null || ((int) $providerConfig['enabled']) !== 1) {
            $this->auditBlocked($ctx, $providerKey, $indicatorType, $caseId, 'PROVIDER_DISABLED', $request);
            throw new ValidationException("Provider '{$providerKey}' is disabled by organization policy.");
        }

        $lifecycle = (string) ($providerConfig['lifecycle_state'] ?? 'active');
        if ($lifecycle === ProviderRegistry::LIFECYCLE_DEPRECATED) {
            $this->auditBlocked($ctx, $providerKey, $indicatorType, $caseId, 'PROVIDER_DEPRECATED', $request);
            throw new ValidationException("Provider '{$providerKey}' is deprecated and cannot perform new lookups.");
        }
        if ($lifecycle === ProviderRegistry::LIFECYCLE_CONDITIONAL) {
            $this->auditBlocked($ctx, $providerKey, $indicatorType, $caseId, 'PROVIDER_TERMS_REVIEW_PENDING', $request);
            throw new ValidationException("Provider '{$providerKey}' is conditional and requires terms-review approval before lookups.");
        }

        // Normalize indicator (CVE uses dedicated strict format validator; IOCs use IocNormalizer)
        $cleanType = strtolower(trim($indicatorType));
        if ($cleanType === 'cve') {
            $cve = strtoupper(trim($rawIndicator));
            if (!FirstEpssAdapter::isValidCveId($cve)) {
                throw new ValidationException('Invalid CVE identifier format. Expected CVE-YYYY-NNNN+.');
            }
            $norm = ['type' => 'cve', 'normalized' => $cve, 'is_private_or_reserved' => false];
        } else {
            $norm = IocNormalizer::normalize($indicatorType, $rawIndicator);
        }
        $normalizedValue = $norm['normalized'];

        if (!in_array($norm['type'], $adapter->supportedIndicatorTypes(), true)) {
            throw new ValidationException("Provider '{$providerKey}' does not support indicator type '{$norm['type']}'.");
        }

        // Data classification guard — fail closed before HTTP transport
        if ($norm['is_private_or_reserved']) {
            $this->auditBlocked($ctx, $providerKey, $norm['type'], $caseId, 'PRIVATE_OR_INTERNAL_BLOCKED', $request);
            throw new ValidationException('Policy blocked external lookup: private, loopback, reserved, or internal indicators must remain local.');
        }
        if ($norm['type'] === 'url') {
            $lex = UrlLexicalAnalyzer::analyze($normalizedValue);
            if ($lex['has_sensitive_query_or_userinfo']) {
                $this->auditBlocked($ctx, $providerKey, 'url', $caseId, 'SENSITIVE_URL_CREDENTIALS_BLOCKED', $request);
                throw new ValidationException('Policy blocked external URL submission: URL contains embedded userinfo or sensitive token/password query parameters.');
            }
        }

        // Check circuit breaker (returns unavailable, never substitutes another provider)
        if (!empty($providerConfig['circuit_open_until']) && strtotime((string) $providerConfig['circuit_open_until'] . ' UTC') > time()) {
            return new NormalizedEnrichmentResult(
                $orgId,
                $providerKey,
                $norm['type'],
                $normalizedValue,
                'lookup',
                NormalizedEnrichmentResult::STATUS_UNAVAILABLE,
                termsProfile: (string) $providerConfig['terms_profile'],
                error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'Provider circuit breaker is temporarily open due to repeated upstream failures.', $now, true)
            );
        }

        // Check fresh non-historical cache
        $cached = $this->repo->findFreshCached($orgId, $providerKey, $norm['type'], $normalizedValue);
        if ($cached !== null && empty($cached['is_historical'])) {
            $summary = json_decode((string) $cached['response_summary_json'], true) ?: [];
            $summary['served_from_cache'] = true;
            return new NormalizedEnrichmentResult(
                organizationId: $orgId,
                providerKey: $providerKey,
                indicatorType: $norm['type'],
                indicatorNormalized: $normalizedValue,
                queryType: (string) $cached['query_type'],
                status: (string) $cached['status'],
                providerResult: $cached['provider_result'],
                providerConfidence: $cached['provider_confidence'] !== null ? (int) $cached['provider_confidence'] : null,
                providerReference: $cached['provider_reference'],
                responseSummary: $summary,
                rawResponseRef: $cached['raw_response_hash'],
                fetchedAtUtc: $cached['fetched_at'],
                expiresAtUtc: $cached['expires_at'],
                visibility: (string) $cached['visibility'],
                quotaRemaining: $cached['quota_remaining'] !== null ? (int) $cached['quota_remaining'] : null,
                termsProfile: (string) $cached['terms_profile'],
                adapterVersion: (string) ($cached['adapter_version'] ?? '2.0.0'),
                attributionText: $cached['attribution_text'] ?? null,
                termsUrl: $cached['terms_url'] ?? null,
                isHistorical: false,
                confirmationRequired: true,
                confirmedBy: $ctx->userId,
                cacheKey: $cached['cache_key'] ?? null
            );
        }

        // Internal ThreatSuite quota gate
        $quotaCheck = $this->repo->consumeQuotaAndResetIfNeeded($orgId, $providerKey);
        if (!$quotaCheck['allowed']) {
            $this->auditBlocked($ctx, $providerKey, $norm['type'], $caseId, 'INTERNAL_QUOTA_EXCEEDED', $request);
            return new NormalizedEnrichmentResult(
                $orgId,
                $providerKey,
                $norm['type'],
                $normalizedValue,
                'lookup',
                NormalizedEnrichmentResult::STATUS_RATE_LIMITED,
                termsProfile: (string) $providerConfig['terms_profile'],
                error: new ProviderError(ProviderError::QUOTA_EXCEEDED, 'ThreatSuite internal daily quota exceeded for this provider.', $now, false)
            );
        }

        $apiKey = $this->decryptProviderKey($providerConfig);
        $result = $adapter->lookup($norm['type'], $normalizedValue, [
            'organization_id' => $orgId,
            'api_key' => $apiKey,
            'cache_ttl_seconds' => (int) $providerConfig['cache_ttl_seconds'],
            'negative_cache_ttl_seconds' => (int) ($providerConfig['negative_cache_ttl_seconds'] ?? 3600),
        ]);

        // Update observed vendor rate limits separately from ThreatSuite internal quota
        if ($result->observedLimit !== null || $result->quotaRemaining !== null || $result->observedResetAfterSeconds !== null) {
            $this->repo->recordObservedQuota($orgId, $providerKey, $result->observedLimit, $result->quotaRemaining, $result->observedResetAfterSeconds);
        }

        // Circuit breaker: not_found / no_match are NOT failures.
        if ($result->isCacheable()) {
            $state = $this->repo->recordProviderSuccess($orgId, $providerKey);
            if ($state['circuit_was_open']) {
                $this->auditCircuitTransition($ctx, $providerKey, 'closed', null, $request);
            }
        } elseif ($result->error !== null && in_array($result->error->errorClass, [
            ProviderError::TIMEOUT,
            ProviderError::PROVIDER_UNAVAILABLE,
            ProviderError::RATE_LIMITED,
        ], true)) {
            $state = $this->repo->recordProviderFailure($orgId, $providerKey, $result->error->errorClass);
            if ($state['opened_now']) {
                $this->auditCircuitTransition($ctx, $providerKey, 'open', $result->error->errorClass, $request);
            }
        }

        $this->repo->saveEnrichment($result, $caseId, $ctx->userId, $now);

        if ($this->relationships !== null && $result->isCacheable()) {
            $safeTarget = $norm['type'] === 'url' ? hash('sha256', $normalizedValue) : $normalizedValue;
            $this->relationships->link(new RelationshipDto(
                $orgId, $caseId,
                $norm['type'], $safeTarget,
                'provider', $providerKey,
                RelationshipDto::TYPE_ENRICHED_BY,
                'provider',
                sprintf('Enriched via %s (%s).', $providerKey, $result->status),
                limitations: $result->attributionText ?? 'External provider observation is distinct from local verdict.'
            ));
        }

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'external_enrichment',
            'enrichment.lookup',
            $result->isCacheable() ? 'success' : 'failure',
            $request,
            'external_provider',
            $providerKey,
            $caseId,
            null,
            [
                'provider' => $providerKey,
                'indicator_type' => $norm['type'],
                'indicator_ref' => hash('sha256', $normalizedValue),
                'visibility' => $result->visibility,
                'status' => $result->status,
                'adapter_version' => $result->adapterVersion,
            ],
            $result->error?->errorClass,
            $ctx->sessionRef
        );

        return $result;
    }

    public function saveProviderConfiguration(
        AuthContext $ctx,
        string $providerKey,
        bool $enabled,
        ?string $rawApiKey,
        int $cacheTtlSeconds,
        int $dailyQuotaLimit,
        Request $request
    ): void {
        $this->rbac->requirePermission($ctx, 'enrichment.configure', $request, 'external_provider', $providerKey);
        $orgId = (int) $ctx->organizationId;
        $this->repo->ensureDefaultsForOrg($orgId);

        if (ProviderRegistry::isDeprecated($providerKey)) {
            throw new ValidationException("Provider '{$providerKey}' is deprecated and cannot be enabled or modified.");
        }

        $row = $this->repo->findForOrg($orgId, $providerKey);
        if ($row === null) {
            throw new ValidationException('Unknown provider.');
        }

        if ($enabled && ($row['lifecycle_state'] ?? 'active') === ProviderRegistry::LIFECYCLE_CONDITIONAL) {
            throw new ValidationException("Provider '{$providerKey}' is conditional pending terms-review approval. Complete terms review before enabling.");
        }

        $encrypted = null;
        $credStatus = null;
        $cleanKey = trim((string) $rawApiKey);
        $requiresKey = ((int) $row['requires_api_key']) === 1;
        if ($requiresKey && $cleanKey !== '') {
            $encKey = (string) $this->config->get('app.encryption_key', '');
            if ($encKey === '') {
                throw new ValidationException('APP_ENCRYPTION_KEY must be set in .env before storing provider credentials.');
            }
            $encrypted = (new Crypto($encKey))->encrypt($cleanKey);
            $credStatus = 'configured';
        } elseif ($enabled && $requiresKey && $row['credential_status'] !== 'configured' && $this->envKeyFor($providerKey) === '') {
            throw new ValidationException('Configure an API credential before enabling this provider.');
        }

        $ttl = max(60, min(604800, $cacheTtlSeconds));
        $quota = max(1, min(100000, $dailyQuotaLimit));
        $this->repo->updateConfig($orgId, $providerKey, $enabled, $encrypted, $credStatus, $ttl, $quota, $ctx->userId);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'external_enrichment',
            'provider.configure',
            'success',
            $request,
            'external_provider',
            $providerKey,
            null,
            null,
            [
                'enabled' => $enabled,
                'credential_updated' => $requiresKey && $cleanKey !== '',
                'cache_ttl_seconds' => $ttl,
                'internal_quota_limit' => $quota,
            ],
            null,
            $ctx->sessionRef
        );
    }

    public function approveTermsReview(AuthContext $ctx, string $providerKey, string $notes, Request $request): void
    {
        $this->rbac->requirePermission($ctx, 'enrichment.configure', $request, 'external_provider', $providerKey);
        $orgId = (int) $ctx->organizationId;
        if (ProviderRegistry::isDeprecated($providerKey)) {
            throw new ValidationException('Deprecated providers cannot be approved via terms review.');
        }
        $row = $this->repo->findForOrg($orgId, $providerKey);
        if ($row === null || ($row['lifecycle_state'] ?? '') !== ProviderRegistry::LIFECYCLE_CONDITIONAL) {
            throw new ValidationException('Only conditional providers require terms-review approval.');
        }
        $this->repo->recordTermsReview($orgId, $providerKey, $ctx->userId);
        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'external_enrichment',
            'provider.terms_reviewed',
            'success',
            $request,
            'external_provider',
            $providerKey,
            null,
            null,
            ['new_lifecycle_state' => 'active', 'review_note' => mb_substr(trim($notes), 0, 240)],
            null,
            $ctx->sessionRef
        );
    }

    public function revokeCredential(AuthContext $ctx, string $providerKey, Request $request): void
    {
        $this->rbac->requirePermission($ctx, 'enrichment.configure', $request, 'external_provider', $providerKey);
        $orgId = (int) $ctx->organizationId;
        $this->repo->revokeCredential($orgId, $providerKey, $ctx->userId);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'external_enrichment',
            'provider.revoke_credential',
            'success',
            $request,
            'external_provider',
            $providerKey,
            null,
            null,
            ['credential_removed' => true],
            null,
            $ctx->sessionRef
        );
    }

    /** Safely remove stored encrypted credentials for all deprecated providers with redacted audit events. */
    public function purgeDeprecatedCredentials(AuthContext $ctx, Request $request): int
    {
        $this->rbac->requirePermission($ctx, 'enrichment.configure', $request, 'external_provider');
        $orgId = (int) $ctx->organizationId;
        $purged = 0;
        foreach (ProviderRegistry::deprecatedKeys() as $key) {
            $row = $this->repo->findForOrg($orgId, $key);
            if ($row !== null && ($row['credential_status'] === 'configured' || !empty($row['credential_encrypted']))) {
                $this->repo->revokeCredential($orgId, $key, $ctx->userId);
                $this->audit->record(
                    $orgId,
                    $ctx->userId,
                    'user',
                    $ctx->roleSnapshot(),
                    'external_enrichment',
                    'provider.deprecated_credential_purged',
                    'success',
                    $request,
                    'external_provider',
                    $key,
                    null,
                    null,
                    ['credential_removed' => true, 'advice' => 'Revoke key at vendor if no longer needed.'],
                    null,
                    $ctx->sessionRef
                );
                $purged++;
            }
        }
        return $purged;
    }

    public function testConnection(AuthContext $ctx, string $providerKey, Request $request): bool
    {
        $this->rbac->requirePermission($ctx, 'enrichment.configure', $request, 'external_provider', $providerKey);
        if (ProviderRegistry::isDeprecated($providerKey)) {
            throw new ValidationException("Provider '{$providerKey}' is deprecated and cannot run connectivity tests.");
        }
        $orgId = (int) $ctx->organizationId;
        $row = $this->repo->findForOrg($orgId, $providerKey);
        $adapter = $this->getAdapter($providerKey);
        if ($row === null || $adapter === null) {
            throw new ValidationException('Unknown provider.');
        }

        $apiKey = $this->decryptProviderKey($row);
        $ok = $adapter->healthCheck(['api_key' => $apiKey]);
        if ($ok) {
            $this->repo->recordProviderSuccess($orgId, $providerKey, true);
        } else {
            $this->repo->recordProviderFailure($orgId, $providerKey, 'HEALTHCHECK_FAILED', true);
        }

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'external_enrichment',
            'provider.health_check',
            $ok ? 'success' : 'failure',
            $request,
            'external_provider',
            $providerKey,
            null,
            null,
            null,
            $ok ? null : 'HEALTHCHECK_FAILED',
            $ctx->sessionRef
        );

        return $ok;
    }

    /** @param array<string, mixed> $providerRow */
    private function decryptProviderKey(array $providerRow): string
    {
        if (!empty($providerRow['credential_encrypted'])) {
            $encKey = (string) $this->config->get('app.encryption_key', '');
            if ($encKey !== '') {
                return (new Crypto($encKey))->decrypt((string) $providerRow['credential_encrypted']);
            }
        }
        return $this->envKeyFor((string) $providerRow['provider_key']);
    }

    private function envKeyFor(string $providerKey): string
    {
        $envName = 'THREATSUITE_PROVIDER_' . strtoupper($providerKey) . '_KEY';
        return (string) ($_ENV[$envName] ?? getenv($envName) ?: '');
    }

    private function auditBlocked(AuthContext $ctx, string $providerKey, string $type, ?int $caseId, string $reason, Request $request): void
    {
        $this->audit->record(
            $ctx->organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'external_enrichment',
            'enrichment.policy_blocked',
            'denied',
            $request,
            'external_provider',
            $providerKey,
            $caseId,
            null,
            ['indicator_type' => $type],
            $reason,
            $ctx->sessionRef
        );
    }

    private function auditCircuitTransition(AuthContext $ctx, string $providerKey, string $state, ?string $reason, Request $request): void
    {
        $this->audit->record(
            $ctx->organizationId,
            $ctx->userId,
            'system',
            $ctx->roleSnapshot(),
            'external_enrichment',
            'provider.circuit_' . $state,
            $state === 'closed' ? 'success' : 'failure',
            $request,
            'external_provider',
            $providerKey,
            null,
            null,
            ['circuit_state' => $state],
            $reason,
            $ctx->sessionRef
        );
    }
}
