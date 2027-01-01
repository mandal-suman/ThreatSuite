<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

final readonly class ObservationDto
{
    public function __construct(
        public string $observationType,
        public string $originalValue,
        public ?string $normalizedValue,
        public string $sourceModule,
        public string $sourceLocation,
        public string $parserVersion,
        public ?string $observedAtUtc = null,
        public ?int $artifactId = null
    ) {
    }
}
