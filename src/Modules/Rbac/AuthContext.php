<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Rbac;

final readonly class AuthContext
{
    /**
     * @param list<string> $roleKeys
     * @param list<string> $roleNames
     * @param list<string> $permissions
     * @param list<array<string, mixed>> $organizations
     */
    public function __construct(
        public int $userId,
        public string $userUid,
        public string $email,
        public string $fullName,
        public bool $isPlatformOwner,
        public ?int $organizationId,
        public string $organizationName,
        public string $organizationSlug,
        public string $organizationTimezone,
        public string $organizationStatus,
        public ?int $membershipId,
        public array $roleKeys,
        public array $roleNames,
        public array $permissions,
        public string $sessionRef,
        public array $organizations = []
    ) {
    }

    public function hasPermission(string $permission): bool
    {
        return in_array($permission, $this->permissions, true);
    }

    public function hasAnyPermission(string ...$permissions): bool
    {
        foreach ($permissions as $permission) {
            if ($this->hasPermission($permission)) {
                return true;
            }
        }
        return false;
    }

    public function hasRole(string $roleKey): bool
    {
        return in_array($roleKey, $this->roleKeys, true);
    }

    public function roleSnapshot(): string
    {
        if ($this->roleKeys === []) {
            return $this->isPlatformOwner ? 'platform_owner' : 'none';
        }
        return implode(',', $this->roleKeys);
    }
}
