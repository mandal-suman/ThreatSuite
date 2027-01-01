<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

/**
 * Shared finding envelope keeping severity, confidence, source kind, provenance,
 * and analyst disposition as strictly separate dimensions.
 */
final readonly class FindingDto
{
    /** @param array<string, mixed> $details */
    public function __construct(
        public int $organizationId,
        public ?int $caseId,
        public ?int $artifactId,
        public ?int $analysisRunId,
        public string $sourceModule, // 'envelopex'|'logsleuth'|'iocvault'|'urlscope'|'dnsscope'|'correlation'|'provider'|'analyst'
        public string $sourceKind,   // 'parser'|'rule'|'heuristic'|'provider'|'correlation'|'analyst'
        public string $findingType,
        public string $title,
        public string $summary,
        public string $severity = 'informational', // 'informational'|'low'|'medium'|'high'|'critical'
        public ?int $confidence = null,            // 0-100 separate from severity
        public ?string $ruleId = null,
        public ?string $ruleVersion = null,
        public ?EvidenceReference $evidenceReference = null,
        public ?string $observedValue = null,
        public ?string $normalizedValue = null,
        public ?string $observedAtUtc = null,
        public string $status = 'open',
        public ?string $limitations = null,
        public array $details = []
    ) {
    }
}
