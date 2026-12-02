<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;
use ThreatSuite\Core\Config;
use ThreatSuite\Core\Crypto;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\IOCVault\IocNormalizer;
use ThreatSuite\Modules\Providers\Adapters\AbuseIpDbAdapter;
use ThreatSuite\Modules\Providers\Adapters\DohAdapter;
use ThreatSuite\Modules\Providers\Adapters\HttpTransport;
use ThreatSuite\Modules\Providers\Adapters\IpInfoLiteAdapter;
use ThreatSuite\Modules\Providers\Adapters\MalwareBazaarAdapter;
use ThreatSuite\Modules\Providers\Adapters\PhishTankAdapter;
use ThreatSuite\Modules\Providers\Adapters\ThreatFoxAdapter;
use ThreatSuite\Modules\Providers\Adapters\UrlhausAdapter;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;
use ThreatSuite\Modules\URLScope\SsrfGuard;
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
        ?HttpTransport $transport = null
    ) {
        $http = $transport ?? new HttpTransport();
        $this->registerAdapter(new AbuseIpDbAdapter($http));
        $this->registerAdapter(new PhishTankAdapter($http));
        $this->registerAdapter(new IpInfoLiteAdapter($http));
        $this->registerAdapter(new DohAdapter('google_doh', $http));
        $this->registerAdapter(new DohAdapter('cloudflare_doh', $http));
        $this->registerAdapter(new UrlhausAdapter($http));
        $this->registerAdapter(new ThreatFoxAdapter($http));
        $this->registerAdapter(new MalwareBazaarAdapter($http));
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
     * Execute an explicit analyst-confirmed external enrichment lookup with policy, quota, cache, and circuit-breaker controls.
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

        $this->repo->ensureDefaultsForOrg($orgId);
        $providerConfig = $this->repo->findForOrg($orgId, $providerKey);
        if ($providerConfig === null || ((int) $providerConfig['enabled']) !== 1) {
            throw new ValidationException("Provider '{$providerKey}' is disabled by organization policy.");
        }

        $norm = IocNormalizer::normalize($indicatorType, $rawIndicator);
        $normalizedValue = $norm['normalized'];

        if (!in_array($norm['type'], $adapter->supportedIndicatorTypes(), true)) {
            throw new ValidationException("Provider '{$providerKey}' does not support indicator type '{$norm['type']}'.");
        }

        // Data classification guard (external_vendor.md Section 8)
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

        // Check circuit breaker
        if (!empty($providerConfig['circuit_open_until']) && strtotime((string) $providerConfig['circuit_open_until'] . ' UTC') > time()) {
            return new NormalizedEnrichmentResult(
                $orgId,
                $providerKey,
                $norm['type'],
                $normalizedValue,
                'lookup',
                'error',
                termsProfile: (string) $providerConfig['terms_profile'],
                error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'Provider circuit breaker is temporarily open due to repeated upstream failures.', $now, true)
            );
        }

        // Check fresh cache first (avoids burning quota on identical org+provider+indicator)
        $cached = $this->repo->findFreshCached($orgId, $providerKey, $norm['type'], $normalizedValue);
        if ($cached !== null) {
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
                termsProfile: (string) $cached['terms_profile']
            );
        }

        // Quota gate
        $quotaCheck = $this->repo->consumeQuotaAndResetIfNeeded($orgId, $providerKey);
        if (!$quotaCheck['allowed']) {
            return new NormalizedEnrichmentResult(
                $orgId,
                $providerKey,
                $norm['type'],
                $normalizedValue,
                'lookup',
                'rate_limited',
                termsProfile: (string) $providerConfig['terms_profile'],
                error: new ProviderError(ProviderError::QUOTA_EXCEEDED, 'Organization daily provider quota exceeded.', $now, false)
            );
        }

        $apiKey = $this->decryptProviderKey($providerConfig);
        $result = $adapter->lookup($norm['type'], $normalizedValue, [
            'organization_id' => $orgId,
            'api_key' => $apiKey,
            'cache_ttl_seconds' => (int) $providerConfig['cache_ttl_seconds'],
        ]);

        if (in_array($result->status, ['success', 'no_match'], true)) {
            $this->repo->recordProviderSuccess($orgId, $providerKey);
        } elseif ($result->error !== null) {
            $this->repo->recordProviderFailure($orgId, $providerKey, $result->error->errorClass);
        }

        $this->repo->saveEnrichment($result, $caseId, $ctx->userId, $now);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'external_enrichment',
            'enrichment.lookup',
            in_array($result->status, ['success', 'no_match'], true) ? 'success' : 'failure',
            $request,
            'external_provider',
            $providerKey,
            $caseId,
            null,
            [
                'provider' => $providerKey,
                'indicator_type' => $norm['type'],
                'indicator_ref' => $norm['type'] === 'url' ? hash('sha256', $normalizedValue) : $normalizedValue,
                'visibility' => $result->visibility,
                'status' => $result->status,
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

        $row = $this->repo->findForOrg($orgId, $providerKey);
        if ($row === null) {
            throw new ValidationException('Unknown provider.');
        }

        $encrypted = null;
        $credStatus = null;
        $cleanKey = trim((string) $rawApiKey);
        if ($cleanKey !== '') {
            $encKey = (string) $this->config->get('app.encryption_key', '');
            if ($encKey === '') {
                throw new ValidationException('APP_ENCRYPTION_KEY must be set in .env before storing provider credentials.');
            }
            $encrypted = (new Crypto($encKey))->encrypt($cleanKey);
            $credStatus = 'configured';
        } elseif ($enabled && ((int) $row['requires_api_key']) === 1 && $row['credential_status'] !== 'configured' && $this->envKeyFor($providerKey) === '') {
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
            ['enabled' => $enabled, 'credential_updated' => $cleanKey !== '', 'cache_ttl_seconds' => $ttl, 'daily_quota_limit' => $quota],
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
            null,
            null,
            $ctx->sessionRef
        );
    }

    public function testConnection(AuthContext $ctx, string $providerKey, Request $request): bool
    {
        $this->rbac->requirePermission($ctx, 'enrichment.configure', $request, 'external_provider', $providerKey);
        $orgId = (int) $ctx->organizationId;
        $row = $this->repo->findForOrg($orgId, $providerKey);
        $adapter = $this->getAdapter($providerKey);
        if ($row === null || $adapter === null) {
            throw new ValidationException('Unknown provider.');
        }

        $apiKey = $this->decryptProviderKey($row);
        $ok = $adapter->healthCheck(['api_key' => $apiKey]);
        if ($ok) {
            $this->repo->recordProviderSuccess($orgId, $providerKey);
        } else {
            $this->repo->recordProviderFailure($orgId, $providerKey, 'HEALTHCHECK_FAILED');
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
}
