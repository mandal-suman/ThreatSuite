<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers\Adapters;

use ThreatSuite\Contracts\NormalizedEnrichmentResult;
use ThreatSuite\Contracts\ProviderAdapterInterface;
use ThreatSuite\Contracts\ProviderError;

/**
 * CIRCL Hashlookup known-file reference dataset adapter (public REST API, CC-BY with attribution).
 * A match indicates presence in a reference dataset; it does NOT establish that a file is benign or malicious.
 */
final class CirclHashlookupAdapter implements ProviderAdapterInterface
{
    public const ADAPTER_VERSION = '2.0.0';
    public const BASE_URL = 'https://hashlookup.circl.lu';
    public const ALLOWED_HOSTS = ['hashlookup.circl.lu'];
    public const ATTRIBUTION = 'Known-file data provided by CIRCL Hashlookup (https://new.circl.lu/services/hashlookup/).';
    public const TERMS_URL = 'https://new.circl.lu/services/hashlookup/';
    public const LIMITATION_NOTE = 'A match indicates presence in a reference dataset; it does not establish that a file is benign or malicious.';

    public const DEFAULT_POSITIVE_TTL = 604800; // 7 days
    public const DEFAULT_NEGATIVE_TTL = 86400;  // 24 hours

    public function __construct(private readonly HttpTransport $http)
    {
    }

    public function providerKey(): string
    {
        return 'circl_hashlookup';
    }

    public function supportedIndicatorTypes(): array
    {
        return ['md5', 'sha1', 'sha256'];
    }

    public function capabilities(): array
    {
        return ['lookup'];
    }

    public function validateConfiguration(array $tenantConfig): bool
    {
        return true; // Public no-key API
    }

    public function lookup(string $indicatorType, string $normalizedIndicator, array $context = []): NormalizedEnrichmentResult
    {
        $orgId = (int) ($context['organization_id'] ?? 0);
        $now = gmdate('Y-m-d H:i:s');
        $type = strtolower(trim($indicatorType));
        $hash = strtolower(trim($normalizedIndicator));
        $positiveTtl = (int) ($context['cache_ttl_seconds'] ?? self::DEFAULT_POSITIVE_TTL);
        $negativeTtl = (int) ($context['negative_cache_ttl_seconds'] ?? self::DEFAULT_NEGATIVE_TTL);
        $cacheKey = NormalizedEnrichmentResult::buildCacheKey($this->providerKey(), self::ADAPTER_VERSION, $type, $hash);

        if (!$this->isValidHash($type, $hash)) {
            return new NormalizedEnrichmentResult(
                organizationId: $orgId,
                providerKey: $this->providerKey(),
                indicatorType: $type,
                indicatorNormalized: $hash,
                queryType: 'known_file_lookup',
                status: NormalizedEnrichmentResult::STATUS_ERROR,
                termsProfile: 'cc_by_with_attribution',
                error: new ProviderError(ProviderError::INVALID_INDICATOR, 'Invalid hash length or non-hex characters for ' . $type . '.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $url = self::BASE_URL . '/lookup/' . $type . '/' . $hash;
        $resp = $this->http->request('GET', $url, ['Accept: application/json'], null, 1, self::ALLOWED_HOSTS);

        if ($resp['timed_out']) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $type, $hash, 'known_file_lookup',
                NormalizedEnrichmentResult::STATUS_TIMEOUT,
                termsProfile: 'cc_by_with_attribution',
                error: new ProviderError(ProviderError::TIMEOUT, 'CIRCL Hashlookup request timed out.', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        if ($resp['status'] === 400) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $type, $hash, 'known_file_lookup',
                NormalizedEnrichmentResult::STATUS_ERROR,
                termsProfile: 'cc_by_with_attribution',
                error: new ProviderError(ProviderError::INVALID_INDICATOR, 'CIRCL Hashlookup rejected hash input (HTTP 400).', $now, false),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        if ($resp['status'] === 404) {
            return new NormalizedEnrichmentResult(
                organizationId: $orgId,
                providerKey: $this->providerKey(),
                indicatorType: $type,
                indicatorNormalized: $hash,
                queryType: 'known_file_lookup',
                status: NormalizedEnrichmentResult::STATUS_NOT_FOUND,
                providerResult: 'No known-file match in CIRCL datasets',
                providerConfidence: null,
                providerReference: $hash,
                responseSummary: [
                    'matched' => false,
                    'limitation' => self::LIMITATION_NOTE,
                ],
                rawResponseRef: hash('sha256', $resp['body'] !== '' ? $resp['body'] : '404:' . $hash),
                fetchedAtUtc: $now,
                expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $negativeTtl),
                visibility: 'hash_only_query',
                termsProfile: 'cc_by_with_attribution',
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        if ($resp['status'] === 429) {
            $retryAfter = isset($resp['headers']['retry-after']) ? max(1, (int) $resp['headers']['retry-after']) : null;
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $type, $hash, 'known_file_lookup',
                NormalizedEnrichmentResult::STATUS_RATE_LIMITED,
                termsProfile: 'cc_by_with_attribution',
                error: new ProviderError(ProviderError::RATE_LIMITED, 'CIRCL Hashlookup rate limited the request.', $now, true, $retryAfter),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey,
                observedResetAfterSeconds: $retryAfter
            );
        }

        if ($resp['status'] < 200 || $resp['status'] >= 300 || $resp['error'] !== null) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $type, $hash, 'known_file_lookup',
                NormalizedEnrichmentResult::STATUS_UNAVAILABLE,
                termsProfile: 'cc_by_with_attribution',
                error: new ProviderError(ProviderError::PROVIDER_UNAVAILABLE, 'CIRCL Hashlookup unavailable (HTTP ' . $resp['status'] . ').', $now, true),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded)) {
            return new NormalizedEnrichmentResult(
                $orgId, $this->providerKey(), $type, $hash, 'known_file_lookup',
                NormalizedEnrichmentResult::STATUS_INVALID_RESPONSE,
                termsProfile: 'cc_by_with_attribution',
                error: new ProviderError(ProviderError::INVALID_RESPONSE, 'Invalid JSON response from CIRCL Hashlookup.', $now),
                adapterVersion: self::ADAPTER_VERSION,
                attributionText: self::ATTRIBUTION,
                termsUrl: self::TERMS_URL,
                cacheKey: $cacheKey
            );
        }

        $norm = $this->normalizeResponse($decoded, $type, $hash);
        return new NormalizedEnrichmentResult(
            organizationId: $orgId,
            providerKey: $this->providerKey(),
            indicatorType: $type,
            indicatorNormalized: $hash,
            queryType: 'known_file_lookup',
            status: $norm->status,
            providerResult: $norm->providerResult,
            providerConfidence: null, // hashlookup:trust is NOT a maliciousness/benign probability
            providerReference: $norm->providerReference,
            responseSummary: $norm->responseSummary,
            rawResponseRef: hash('sha256', $resp['body']),
            fetchedAtUtc: $now,
            expiresAtUtc: gmdate('Y-m-d H:i:s', time() + $positiveTtl),
            visibility: 'hash_only_query',
            termsProfile: 'cc_by_with_attribution',
            adapterVersion: self::ADAPTER_VERSION,
            attributionText: self::ATTRIBUTION,
            termsUrl: self::TERMS_URL,
            cacheKey: $cacheKey
        );
    }

    public function sync(?string $cursor, array $context = []): array
    {
        return ['records' => [], 'next_cursor' => null, 'error' => null];
    }

    public function healthCheck(array $tenantConfig): bool
    {
        $resp = $this->http->request('GET', self::BASE_URL . '/info', ['Accept: application/json'], null, 0, self::ALLOWED_HOSTS);
        return $resp['status'] >= 200 && $resp['status'] < 300 && $resp['error'] === null;
    }

    public function normalizeResponse(array $rawResponse, string $indicatorType, string $normalizedIndicator): NormalizedEnrichmentResult
    {
        $source = isset($rawResponse['source']) ? (string) $rawResponse['source'] : null;
        $fileName = isset($rawResponse['FileName']) ? (string) $rawResponse['FileName'] : null;
        $fileSize = isset($rawResponse['FileSize']) ? (int) $rawResponse['FileSize'] : null;
        $mimeType = isset($rawResponse['MimeType']) ? (string) $rawResponse['MimeType'] : null;
        $hashlookupTrust = isset($rawResponse['hashlookup:trust']) ? (int) $rawResponse['hashlookup:trust'] : null;
        $knownMalicious = isset($rawResponse['KnownMalicious']) ? (string) $rawResponse['KnownMalicious'] : null;

        return new NormalizedEnrichmentResult(
            organizationId: 0,
            providerKey: $this->providerKey(),
            indicatorType: $indicatorType,
            indicatorNormalized: $normalizedIndicator,
            queryType: 'known_file_lookup',
            status: NormalizedEnrichmentResult::STATUS_MATCH,
            providerResult: 'Known-file database match' . ($source !== null && $source !== '' ? " ({$source})" : ''),
            providerConfidence: null,
            providerReference: $rawResponse['SHA-256'] ?? $rawResponse['SHA-1'] ?? $rawResponse['MD5'] ?? $normalizedIndicator,
            responseSummary: [
                'matched' => true,
                'source' => $source,
                'file_name' => $fileName,
                'file_size' => $fileSize,
                'mime_type' => $mimeType,
                'hashlookup_trust' => $hashlookupTrust,
                'known_malicious_source' => $knownMalicious,
                'product_code' => $rawResponse['ProductCode'] ?? null,
                'rds_package' => $rawResponse['RDS:package_id'] ?? null,
                'db' => $rawResponse['db'] ?? null,
                'limitation' => self::LIMITATION_NOTE,
            ],
            adapterVersion: self::ADAPTER_VERSION,
            attributionText: self::ATTRIBUTION,
            termsUrl: self::TERMS_URL
        );
    }

    public function quotaState(array $responseHeaders): array
    {
        return ['remaining' => null, 'limit' => null, 'reset_after_seconds' => null];
    }

    public function isValidHash(string $type, string $hash): bool
    {
        return match ($type) {
            'md5' => preg_match('/^[a-f0-9]{32}$/', $hash) === 1,
            'sha1' => preg_match('/^[a-f0-9]{40}$/', $hash) === 1,
            'sha256' => preg_match('/^[a-f0-9]{64}$/', $hash) === 1,
            default => false,
        };
    }
}
