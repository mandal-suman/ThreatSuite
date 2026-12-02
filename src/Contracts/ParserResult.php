<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

final readonly class ParserResult
{
    /**
     * @param list<IocSightingDto> $sightings
     * @param list<array<string, mixed>> $findings
     * @param list<string> $errors
     * @param array<string, mixed> $structuredData
     * @param array<string, mixed> $qualityMetrics
     */
    public function __construct(
        public string $moduleKey,
        public string $parserVersion,
        public string $status, // 'completed' | 'partial' | 'failed'
        public array $structuredData = [],
        public array $sightings = [],
        public array $findings = [],
        public array $qualityMetrics = [],
        public array $errors = [],
        public int $durationMs = 0
    ) {
    }
}
