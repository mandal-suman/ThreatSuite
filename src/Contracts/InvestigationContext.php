<?php

declare(strict_types=1);

namespace ThreatSuite\Contracts;

use ThreatSuite\Modules\Rbac\AuthContext;

/**
 * Immutable server-side investigation context shared across controllers and services.
 * Always constructed from authenticated session membership — never from untrusted browser org IDs.
 */
final readonly class InvestigationContext
{
    /** @param list<string> $requiredCapabilities */
    public function __construct(
        public int $actorUserId,
        public string $actorType, // 'user' | 'system' | 'service'
        public string $roleSnapshot,
        public int $organizationId,
        public ?int $caseId,
        public string $caseAccessScope, // 'organization' | 'case_restricted'
        public string $requestId,
        public string $timezone = 'UTC',
        public string $locale = 'en_US',
        public ?int $selectedArtifactId = null,
        public ?string $selectedFindingUid = null,
        public ?string $selectedIocUid = null,
        public array $requiredCapabilities = [],
        public ?string $sessionRef = null
    ) {
    }

    public static function fromAuth(
        AuthContext $auth,
        string $requestId,
        ?int $caseId = null,
        string $caseAccessScope = 'organization',
        ?int $selectedArtifactId = null,
        ?string $selectedFindingUid = null,
        ?string $selectedIocUid = null,
        array $requiredCapabilities = []
    ): self {
        if ($auth->organizationId === null || $auth->organizationId <= 0) {
            throw new \InvalidArgumentException('InvestigationContext requires an authenticated organization membership.');
        }
        return new self(
            actorUserId: $auth->userId,
            actorType: 'user',
            roleSnapshot: $auth->roleSnapshot(),
            organizationId: (int) $auth->organizationId,
            caseId: $caseId,
            caseAccessScope: $caseAccessScope,
            requestId: $requestId,
            timezone: $auth->organizationTimezone ?: 'UTC',
            locale: 'en_US',
            selectedArtifactId: $selectedArtifactId,
            selectedFindingUid: $selectedFindingUid,
            selectedIocUid: $selectedIocUid,
            requiredCapabilities: $requiredCapabilities,
            sessionRef: $auth->sessionRef
        );
    }

    public function withCase(int $caseId, string $accessScope = 'organization'): self
    {
        return new self(
            $this->actorUserId, $this->actorType, $this->roleSnapshot, $this->organizationId,
            $caseId, $accessScope, $this->requestId, $this->timezone, $this->locale,
            $this->selectedArtifactId, $this->selectedFindingUid, $this->selectedIocUid,
            $this->requiredCapabilities, $this->sessionRef
        );
    }
}
