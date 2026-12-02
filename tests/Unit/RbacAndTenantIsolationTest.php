<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\AuthorizationException;
use ThreatSuite\Core\Exceptions\TenantIsolationException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Logger;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditRepository;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacDefinitions;
use ThreatSuite\Modules\Rbac\RbacRepository;
use ThreatSuite\Modules\Rbac\RbacService;

final class RbacAndTenantIsolationTest extends TestCase
{
    private function makeRbacService(?RbacRepository $repoStub = null, ?AuditService $auditStub = null): RbacService
    {
        $db = $this->createStub(Database::class);
        $repo = $repoStub ?? $this->createStub(RbacRepository::class);
        $audit = $auditStub ?? new AuditService($this->createStub(AuditRepository::class), new Logger(sys_get_temp_dir()));
        return new RbacService($repo, $audit, $db);
    }

    private function makeContext(int $orgId, array $permissions, array $roles = ['analyst'], int $userId = 10): AuthContext
    {
        return new AuthContext(
            userId: $userId,
            userUid: 'user-uid-10',
            email: 'analyst@org1.example',
            fullName: 'Analyst One',
            isPlatformOwner: false,
            organizationId: $orgId,
            organizationName: 'Org ' . $orgId,
            organizationSlug: 'org-' . $orgId,
            organizationTimezone: 'UTC',
            organizationStatus: 'active',
            membershipId: 100,
            roleKeys: $roles,
            roleNames: $roles,
            permissions: $permissions,
            sessionRef: 'sessref123456789'
        );
    }

    public function testCrossTenantAccessThrowsAndLogsAudit(): void
    {
        $auditMock = $this->createMock(AuditService::class);
        $auditMock->expects($this->once())
            ->method('record')
            ->with(
                1,
                10,
                'user',
                'analyst',
                'security',
                'tenant.isolation_blocked',
                'denied'
            );

        $rbac = $this->makeRbacService(null, $auditMock);
        $ctxOrg1 = $this->makeContext(1, RbacDefinitions::systemRoles()['analyst']['permissions']);
        $request = new Request([], [], ['REMOTE_ADDR' => '127.0.0.1']);

        $this->expectException(TenantIsolationException::class);
        $rbac->assertTenantScope($ctxOrg1, 2, $request, 'case', '42');
    }

    public function testAnalystCannotAccessAdminPermissions(): void
    {
        $analystPerms = RbacDefinitions::systemRoles()['analyst']['permissions'];
        $ctx = $this->makeContext(1, $analystPerms, ['analyst']);
        $rbac = $this->makeRbacService();
        $request = new Request([], [], ['REMOTE_ADDR' => '127.0.0.1']);

        $this->assertFalse($ctx->hasPermission('users.invite'));
        $this->assertFalse($ctx->hasPermission('settings.manage'));
        $this->assertFalse($ctx->hasPermission('audit.read'));
        $this->assertFalse($ctx->hasPermission('roles.assign'));

        $this->expectException(AuthorizationException::class);
        $rbac->requirePermission($ctx, 'users.invite', $request, 'users');
    }

    public function testRestrictedCaseAccessControl(): void
    {
        $rbac = $this->makeRbacService();
        $analystPerms = RbacDefinitions::systemRoles()['analyst']['permissions'];
        $ctx = $this->makeContext(1, $analystPerms, ['analyst'], 10);

        $restrictedCase = [
            'id' => 5,
            'organization_id' => 1,
            'access_policy' => 'restricted',
            'lead_analyst_id' => 99,
            'created_by' => 99,
        ];

        // Non-member denied
        $this->assertFalse($rbac->canAccessCase($ctx, $restrictedCase, null));
        // Member allowed
        $this->assertTrue($rbac->canAccessCase($ctx, $restrictedCase, ['user_id' => 10, 'access_level' => 'collaborator']));
        // Cross-org denied even if member row passed
        $otherOrgCase = array_merge($restrictedCase, ['organization_id' => 2]);
        $this->assertFalse($rbac->canAccessCase($ctx, $otherOrgCase, ['user_id' => 10, 'access_level' => 'collaborator']));
    }

    public function testPreventsDisablingOrDemotingLastOrgAdmin(): void
    {
        $repo = $this->createStub(RbacRepository::class);
        $repo->method('countActiveOrgAdmins')->willReturn(0);
        $repo->method('findRoleByKeyForOrg')->willReturn(['id' => 2, 'role_key' => 'org_admin']);

        $rbac = $this->makeRbacService($repo);

        $this->expectException(ValidationException::class);
        $rbac->ensureLastAdminRemains(1, 5, [4], false);
    }
}
