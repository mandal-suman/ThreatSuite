<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Rbac;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\AuthorizationException;
use ThreatSuite\Core\Exceptions\TenantIsolationException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;

class RbacService
{
    public function __construct(
        private readonly RbacRepository $repo,
        private readonly AuditService $audit,
        private readonly Database $db
    ) {
    }

    /** @param array<string, mixed> $sessionRow */
    public function resolveAuthContext(array $sessionRow): ?AuthContext
    {
        $userId = (int) $sessionRow['user_id'];
        $isPlatformOwner = ((int) ($sessionRow['is_platform_owner'] ?? 0)) === 1;
        $orgs = $this->repo->listUserOrganizations($userId);

        $sessionOrgId = $sessionRow['organization_id'] !== null ? (int) $sessionRow['organization_id'] : null;
        if ($sessionOrgId === null && $orgs !== []) {
            $sessionOrgId = (int) $orgs[0]['id'];
        }

        $orgName = 'Platform';
        $orgSlug = 'platform';
        $orgTimezone = 'UTC';
        $orgStatus = 'active';
        $membershipId = null;
        $roleKeys = [];
        $roleNames = [];
        $permissions = [];

        if ($sessionOrgId !== null) {
            $membership = $this->repo->findActiveMembership($userId, $sessionOrgId);
            if ($membership !== null) {
                if ($membership['org_status'] !== 'active' && !$isPlatformOwner) {
                    return null;
                }
                $orgName = (string) $membership['org_name'];
                $orgSlug = (string) $membership['org_slug'];
                $orgTimezone = (string) $membership['org_timezone'];
                $orgStatus = (string) $membership['org_status'];
                $membershipId = (int) $membership['id'];

                $roles = $this->repo->getMembershipRoles($membershipId);
                foreach ($roles as $r) {
                    $roleKeys[] = (string) $r['role_key'];
                    $roleNames[] = (string) $r['name'];
                }
                $permissions = $this->repo->getEffectivePermissionsForMembership($membershipId);
            } elseif (!$isPlatformOwner) {
                return null;
            }
        }

        if ($isPlatformOwner) {
            $platformPerms = RbacDefinitions::systemRoles()['platform_owner']['permissions'];
            $permissions = array_values(array_unique(array_merge($permissions, $platformPerms)));
            if (!in_array('platform_owner', $roleKeys, true)) {
                $roleKeys[] = 'platform_owner';
                $roleNames[] = 'Platform Owner';
            }
        }

        $userRow = $this->db->fetchOne('SELECT user_uid, email, full_name FROM users WHERE id = ?', [$userId]);
        if ($userRow === null) {
            return null;
        }

        return new AuthContext(
            userId: $userId,
            userUid: (string) $userRow['user_uid'],
            email: (string) $userRow['email'],
            fullName: (string) $userRow['full_name'],
            isPlatformOwner: $isPlatformOwner,
            organizationId: $sessionOrgId,
            organizationName: $orgName,
            organizationSlug: $orgSlug,
            organizationTimezone: $orgTimezone,
            organizationStatus: $orgStatus,
            membershipId: $membershipId,
            roleKeys: $roleKeys,
            roleNames: $roleNames,
            permissions: $permissions,
            sessionRef: (string) $sessionRow['session_ref'],
            organizations: $orgs
        );
    }

    public function requirePermission(AuthContext $ctx, string $permission, Request $request, ?string $entityType = null, ?string $entityId = null, ?int $caseId = null): void
    {
        if ($ctx->hasPermission($permission)) {
            return;
        }

        $this->audit->record(
            $ctx->organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'authorization',
            'authz.denied',
            'denied',
            $request,
            $entityType,
            $entityId,
            $caseId,
            null,
            ['required_permission' => $permission],
            'MISSING_PERMISSION',
            $ctx->sessionRef
        );

        throw new AuthorizationException('You do not have permission (' . $permission . ') to perform this action.');
    }

    public function assertTenantScope(AuthContext $ctx, int $resourceOrgId, Request $request, string $entityType, string $entityId): void
    {
        if ($ctx->organizationId !== null && $ctx->organizationId === $resourceOrgId) {
            return;
        }

        $this->audit->record(
            $ctx->organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'security',
            'tenant.isolation_blocked',
            'denied',
            $request,
            $entityType,
            $entityId,
            null,
            null,
            ['attempted_organization_id' => $resourceOrgId],
            'TENANT_MISMATCH',
            $ctx->sessionRef
        );

        throw new TenantIsolationException();
    }

    /**
     * Evaluate whether the actor can access a specific case based on tenant, role, and case access policy.
     *
     * @param array<string, mixed> $caseRow
     * @param array<string, mixed>|null $caseMemberRow
     */
    public function canAccessCase(AuthContext $ctx, array $caseRow, ?array $caseMemberRow): bool
    {
        if ($ctx->organizationId === null || (int) $caseRow['organization_id'] !== $ctx->organizationId) {
            return false;
        }
        if (!$ctx->hasPermission('cases.read')) {
            return false;
        }
        if ($ctx->hasPermission('cases.read_all')) {
            return true;
        }
        if ((string) $caseRow['access_policy'] === 'organization') {
            return true;
        }
        if ((int) ($caseRow['lead_analyst_id'] ?? 0) === $ctx->userId || (int) $caseRow['created_by'] === $ctx->userId) {
            return true;
        }
        return $caseMemberRow !== null;
    }

    /** @param list<int> $newRoleIds */
    public function ensureLastAdminRemains(int $organizationId, int $targetUserId, array $newRoleIds, bool $disablingUser = false): void
    {
        $remainingAdmins = $this->repo->countActiveOrgAdmins($organizationId, $targetUserId);
        if ($remainingAdmins > 0) {
            return;
        }

        if ($disablingUser) {
            throw new ValidationException('Cannot disable or remove the last active Organization Administrator.', ['role' => 'Organization requires at least one active administrator.']);
        }

        $orgAdminRole = $this->repo->findRoleByKeyForOrg('org_admin', $organizationId);
        $orgAdminRoleId = $orgAdminRole !== null ? (int) $orgAdminRole['id'] : 0;
        if (!in_array($orgAdminRoleId, $newRoleIds, true)) {
            throw new ValidationException('Cannot remove the Organization Administrator role from the last active administrator.', ['roles' => 'At least one active Organization Administrator must remain.']);
        }
    }
}
