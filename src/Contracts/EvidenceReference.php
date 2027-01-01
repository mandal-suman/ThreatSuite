<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

final readonly class EvidenceReference
{
    public function __construct(
        public int $artifactId,
        public string $locatorType, // 'line' | 'record' | 'mime_part' | 'header' | 'byte_range' | 'field' | 'url_hop'
        public string $locatorValue,
        public ?string $excerpt = null
    ) {
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'artifact_id' => $this->artifactId,
            'locator_type' => $this->locatorType,
            'locator_value' => $this->locatorValue,
            'excerpt' => $this->excerpt !== null ? mb_substr($this->excerpt, 0, 240) : null,
        ];
    }
}
