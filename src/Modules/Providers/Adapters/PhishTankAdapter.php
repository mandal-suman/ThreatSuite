<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;
use ThreatSuite\Modules\URLScope\SsrfGuard;
use ThreatSuite\Modules\URLScope\UrlLexicalAnalyzer;

/**
 * PhishTank URL Check adapter (conditional pending Cisco EULA verification).
 * Strips fragments, blocks sensitive URLs/private hosts, sends descriptive User-Agent,
 * parses dynamic rate-limit headers, and maps HTTP 509 to rate_limited.
 */
final class PhishTankAdapter implements ProviderAdapterInterface
{
    public const ADAPTER_VERSION = '2.0.0';
    public const ENDPOINT = 'https://checkurl.dev.phishtank.com/checkurl/';
    public const ALLOWED_HOSTS = ['checkurl.dev.phishtank.com'];
    public const ATTRIBUTION = 'Phishing URL verification data from PhishTank (https://phishtank.org/).';
    public const TERMS_URL = 'https://phishtank.org/terms.php';

    public function __construct(
        private readonly HttpTransport $http,
        private readonly string $userAgent = 'ThreatSuite/2.0 (+https://localhost/threatsuite)'
    ) {
    }

    public function providerKey(): string
    {
        return 'phishtank';
    }

    public function supportedIndicatorTypes(): array
    {
        return ['url'];
    }

    public function capabilities(): array
    {
        return ['lookup'];
    }

    public function validateConfiguration(array $tenantConfig): bool
    {
        return !empty($tenantConfig['api_key']);
    }

    public function lookup(string $indicatorType, string $normalizedIndicator, array $context = []): NormalizedEnrichmentResult
    {
        $orgId = (int) ($context['organization_id'] ?? 0);
        $apiKey = (string) ($context['api_key'] ?? '');
        $ttl = (int) ($context['cache_ttl_seconds'] ?? 3600);
        $negativeTtl = (int) ($context['negative_cache_ttl_seconds'] ?? 1800);
        $now = gmdate('Y-m-d H:i:s');

        // Strip URL fragment before lookup (never silently strip sensitive query parameters)
        $cleanUrl = self::stripFragment(trim($normalizedIndicator));
        $cacheKey = NormalizedEnrichmentResult::buildCacheKey($this->providerKey(), self::ADAPTER_VERSION, 'url', $cleanUrl);

        $sensitiveReason = self::checkSensitiveOrInternalUrl($cleanUrl);
        if ($sensitiveReason !== null) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'url', $cleanUrl, 'url_check',
                NormalizedEnrichmentResult::STATUS_BLOCKED_SENSITIVE,
                termsProfile: 'conditional_cisco_eula_review',
                error: new ProviderError(ProviderError::SENSITIVE_DATA_BLOCKED, $sensitiveReason, $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $postFields = ['url' => $cleanUrl, 'format' => 'json'];
        if ($apiKey !== '') {
            $postFields['app_key'] = $apiKey;
        }

        $resp = $this->http->request(
            'POST',
            self::ENDPOINT,
            [
                'Content-Type: application/x-www-form-urlencoded',
                'Accept: application/json',
                'User-Agent: ' . $this->userAgent,
            ],
            http_build_query($postFields),
            0,
            self::ALLOWED_HOSTS
        );

        $quota = $this->quotaState($resp['headers']);
        if ($resp['timed_out']) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'url', $cleanUrl, 'url_check',
                NormalizedEnrichmentResult::STATUS_TIMEOUT,
                termsProfile: 'conditional_cisco_eula_review',
                error: new ProviderError(ProviderError::TIMEOUT, 'PhishTank request timed out.', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }
        if ($resp['status'] === 509 || $resp['status'] === 429) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'url', $cleanUrl, 'url_check',
                NormalizedEnrichmentResult::STATUS_RATE_LIMITED,
                quotaRemaining: $quota['remaining'],
                termsProfile: 'conditional_cisco_eula_review',
                error: new ProviderError(ProviderError::RATE_LIMITED, 'PhishTank request limit exceeded (HTTP ' . $resp['status'] . ').', $now, true, $quota['reset_after_seconds']),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey,
                observedLimit: $quota['limit'],
                observedResetAfterSeconds: $quota['reset_after_seconds']
            );
        }
        if ($resp['status'] === 401 || $resp['status'] === 403) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'url', $cleanUrl, 'url_check',
                NormalizedEnrichmentResult::STATUS_AUTH_ERROR,
                termsProfile: 'conditional_cisco_eula_review',
                error: new ProviderError(ProviderError::AUTH_FAILED, 'PhishTank API key rejected.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }
        if ($resp['status'] < 200 || $resp['status'] >= 300 || $resp['error'] !== null) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'url', $cleanUrl, 'url_check',
                NormalizedEnrichmentResult::STATUS_UNAVAILABLE,
                termsProfile: 'conditional_cisco_eula_review',
                error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'PhishTank unavailable (HTTP ' . $resp['status'] . ').', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded) || !isset($decoded['results']) || !is_array($decoded['results'])) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), 'url', $cleanUrl, 'url_check',
                NormalizedEnrichmentResult::STATUS_INVALID_RESPONSE,
                termsProfile: 'conditional_cisco_eula_review',
                error: new ProviderError(ProviderError::INVALID_RESPONSE, 'Invalid PhishTank JSON response.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $norm = $this->normalizeResponse($decoded, 'url', $cleanUrl);
        $effectiveTtl = $norm->isPositiveMatch() ? min(3600, max(60, $ttl)) : min(3600, max(900, $negativeTtl));

        return new NormalizedEnrichmentResult(
            organizationId: $orgId,
            providerKey: $this->providerKey(),
            indicatorType: 'url',
            indicatorNormalized: $cleanUrl,
            queryType: 'url_check',
            status: $norm->status,
            providerResult: $norm->providerResult,
            providerConfidence: $norm->providerConfidence,
            providerReference: $norm->providerReference,
            responseSummary: $norm->responseSummary,
            rawResponseRef: hash('sha256', $resp['body']),
            fetchedAtUtc: $now,
            expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $effectiveTtl),
            visibility: 'submitted_url_lookup',
            quotaRemaining: $quota['remaining'],
            termsProfile: 'conditional_cisco_eula_review',
            adapterVersion: self::ADAPTER_VERSION,
            attributionText: self::ATTRIBUTION,
            termsUrl: self::TERMS_URL,
            cacheKey: $cacheKey,
            observedLimit: $quota['limit'],
            observedResetAfterSeconds: $quota['reset_after_seconds']
        );
    }

    public function sync(?string $cursor, array $context = []): array
    {
        return ['records' => [], 'next_cursor' => null, 'error' => null];
    }

    public function healthCheck(array $tenantConfig): bool
    {
        if (!$this->validateConfiguration($tenantConfig)) {
            return false;
        }
        $res = $this->lookup('url', 'https://example.org/threatsuite-healthcheck', ['api_key' => $tenantConfig['api_key'], 'organization_id' => 0]);
        return $res->isPositiveMatch() || $res->isNegativeNoMatch();
    }

    public function normalizeResponse(array $rawResponse, string $indicatorType, string $normalizedIndicator): NormalizedEnrichmentResult
    {
        $r = is_array($rawResponse['results'] ?? null) ? $rawResponse['results'] : [];
        $inDb = (bool) ($r['in_database'] ?? false);
        $valid = isset($r['valid']) ? (bool) $r['valid'] : null;
        $verified = isset($r['verified']) ? (bool) $r['verified'] : null;

        if (!$inDb) {
            $status = NormalizedEnrichmentResult::STATUS_NOT_FOUND;
            $verdict = 'No match found in PhishTank database (does not prove URL is benign)';
        } else {
            $status = NormalizedEnrichmentResult::STATUS_MATCH;
            if ($verified === true && $valid === true) {
                $verdict = 'Listed in PhishTank (verified valid phish)';
            } elseif ($verified === true && $valid === false) {
                $verdict = 'Listed in PhishTank (verified not currently valid)';
            } else {
                $verdict = 'Listed in PhishTank (verification status incomplete)';
            }
        }

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'url_check',
            status: $status,
            providerResult: $verdict,
            providerConfidence: null,
            providerReference: isset($r['phish_id']) ? (string) $r['phish_id'] : null,
            responseSummary: [
                'in_database' => $inDb,
                'verified' => $verified,
                'valid' => $valid,
                'phish_id' => $r['phish_id'] ?? null,
                'verified_at' => $r['verified_at'] ?? null,
                'submitted_at' => $r['submitted_at'] ?? null,
                'phish_detail_page' => $r['phish_detail_page'] ?? null,
            ],
            adapterVersion: self::ADAPTER_VERSION,
            attributionText: self::ATTRIBUTION,
            termsUrl: self::TERMS_URL
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        $limit = isset($responseHeaders['x-request-limit']) ? (int) $responseHeaders['x-request-limit'] : null;
        $count = isset($responseHeaders['x-request-count']) ? (int) $responseHeaders['x-request-count'] : null;
        $interval = isset($responseHeaders['x-request-limit-interval']) ? (int) $responseHeaders['x-request-limit-interval'] : null;
        $retryAfter = isset($responseHeaders['retry-after']) ? (int) $responseHeaders['retry-after'] : $interval;
        return [
            'remaining' => ($limit !== null && $count !== null) ? max(0, $limit - $count) : null,
            'limit' => $limit,
            'reset_after_seconds' => $retryAfter,
        ];
    }

    public static function stripFragment(string $url): string
    {
        $hashPos = strpos($url, '#');
        return $hashPos === false ? $url : substr($url, 0, $hashPos);
    }

    public static function checkSensitiveOrInternalUrl(string $url): ?string
    {
        $parts = parse_url($url);
        if (!is_array($parts)) {
            return 'Invalid URL syntax blocked before external lookup.';
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if (!in_array($scheme, ['http', 'https'], true)) {
            return 'Only http/https URLs may be submitted to PhishTank.';
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            return 'URL contains embedded credentials (userinfo) and is blocked from external submission.';
        }
        $host = strtolower(rtrim(trim((string) ($parts['host'] ?? ''), '[]'), '.'));
        if ($host === '' || SsrfGuard::isForbiddenHostname($host) || str_ends_with($host, '.corp') || str_ends_with($host, '.intranet')) {
            return 'Internal or localhost URLs are blocked from external submission.';
        }
        if (filter_var($host, FILTER_VALIDATE_IP) !== false && SsrfGuard::isForbiddenIp($host)) {
            return 'Private, loopback, link-local, or reserved IP literal URLs are blocked from external submission.';
        }
        $lex = UrlLexicalAnalyzer::analyze($url);
        if (!empty($lex['has_sensitive_query_or_userinfo'])) {
            return 'URL contains sensitive query parameters (e.g. token, password, session, signature) and is blocked from external submission.';
        }
        return null;
    }
}
