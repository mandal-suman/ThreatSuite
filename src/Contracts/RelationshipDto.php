<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

/**
 * Explicit evidence-backed edge between two tenant-scoped entities.
 */
final readonly class RelationshipDto
{
    public const TYPE_EXTRACTED_FROM = 'extracted_from';
    public const TYPE_OBSERVED_IN = 'observed_in';
    public const TYPE_REDIRECTS_TO = 'redirects_to';
    public const TYPE_RESOLVES_TO = 'resolves_to';
    public const TYPE_SHARES_HASH = 'shares_hash';
    public const TYPE_MATCHED_IOC = 'matched_ioc';
    public const TYPE_SEEN_IN_CASE = 'seen_in_case';
    public const TYPE_ENRICHED_BY = 'enriched_by';
    public const TYPE_RELATED_BY_RULE = 'related_by_rule';

    public function __construct(
        public int $organizationId,
        public ?int $caseId,
        public string $sourceType,
        public string $sourceId,
        public string $targetType,
        public string $targetId,
        public string $relationshipType,
        public string $originModule,
        public string $explanation,
        public ?int $artifactId = null,
        public ?string $findingUid = null,
        public ?string $ruleId = null,
        public ?string $ruleVersion = null,
        public ?string $observedAtUtc = null,
        public ?string $limitations = null
    ) {
    }
}
