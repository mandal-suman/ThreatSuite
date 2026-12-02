<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

/**
 * Shared provider-adapter contract (external_vendor.md Section 7.2).
 * Concrete vendor integrations must implement this interface in Release 3.
 */
interface ProviderAdapterInterface
{
    public function providerKey(): string;

    /** @return list<string> */
    public function supportedIndicatorTypes(): array;

    /** @return list<string> e.g. ['lookup', 'feed_sync', 'scan_submit', 'result_fetch', 'dns_resolve'] */
    public function capabilities(): array;

    /** @param array<string, mixed> $tenantConfig */
    public function validateConfiguration(array $tenantConfig): bool;

    /** @param array<string, mixed> $context */
    public function lookup(string $indicatorType, string $normalizedIndicator, array $context = []): NormalizedEnrichmentResult;

    /** @param array<string, mixed> $context
     *  @return array{records: list<array<string, mixed>>, next_cursor: ?string, error: ?ProviderError}
     */
    public function sync(?string $cursor, array $context = []): array;

    /** @param array<string, mixed> $tenantConfig */
    public function healthCheck(array $tenantConfig): bool;

    /** @param array<string, mixed> $rawResponse */
    public function normalizeResponse(array $rawResponse, string $indicatorType, string $normalizedIndicator): NormalizedEnrichmentResult;

    /** @param array<string, string> $responseHeaders
     *  @return array{remaining: ?int, limit: ?int, reset_after_seconds: ?int}
     */
    public function quotaState(array $responseHeaders): array;
}
