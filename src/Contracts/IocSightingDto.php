<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

final readonly class IocSightingDto
{
    /** @param array<string, mixed> $metadata */
    public function __construct(
        public int $organizationId,
        public ?int $caseId,
        public ?int $artifactId,
        public string $sourceModule,
        public string $indicatorType, // 'ipv4'|'ipv6'|'domain'|'url'|'email'|'md5'|'sha1'|'sha256'
        public string $originalValue,
        public string $normalizedValue,
        public string $fieldContext,
        public string $observedAtUtc,
        public ?int $lineReference = null,
        public array $metadata = []
    ) {
    }
}
