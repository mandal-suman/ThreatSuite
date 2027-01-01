<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

final readonly class ArtifactReference
{
    public function __construct(
        public int $artifactId,
        public int $organizationId,
        public int $caseId,
        public string $sourceModule,
        public string $artifactType,
        public string $sha256Hash,
        public ?string $sourceLocation = null
    ) {
    }
}
