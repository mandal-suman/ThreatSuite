<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX\Contracts;

interface EmailConnectorInterface
{
    public function connectorType(): string;

    public function displayName(): string;

    /** @return list<string> */
    public function requiredScopes(): array;

    /**
     * Validate configuration parameters and credential readiness without falsifying connectivity.
     *
     * @param array<string, mixed> $config
     * @return array{ready: bool, status: string, message: string}
     */
    public function validateConfiguration(array $config, ?string $decryptedSecret): array;

    /**
     * Pull reported raw RFC 5322 messages if configured and reachable.
     *
     * @param array<string, mixed> $config
     * @return array{
     *   ok: bool,
     *   messages: list<array{external_id: string, raw_eml: string, reporter_email: ?string, reported_at_utc: ?string}>,
     *   error: ?string
     * }
     */
    public function fetchReportedMessages(array $config, ?string $decryptedSecret, int $limit = 10): array;
}
