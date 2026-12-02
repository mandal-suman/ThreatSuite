<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Rbac;

use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Auth\AuthService;
use ThreatSuite\Modules\Auth\UserRepository;

final class RbacController
{
    public function __construct(
        private readonly RbacRepository $rbacRepo,
        private readonly RbacService $rbac,
        private readonly UserRepository $users,
        private readonly AuthService $auth,
        private readonly AuditService $audit,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function usersIndex(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'users.read', $request, 'users');
        $orgId = (int) $ctx->organizationId;

        return Response::html($this->view->render('admin/users', [
            'pageTitle' => 'Users & Roles',
            'breadcrumbs' => [
                ['label' => 'Administration', 'url' => '/admin/organization'],
                ['label' => 'Users & Roles', 'url' => '/admin/users'],
            ],
            'members' => $this->users->listOrganizationUsers($orgId),
            'roles' => $this->rbacRepo->listRolesForOrganization($orgId),
            'inviteNotice' => $this->sessions->flash('invite_notice'),
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function inviteUser(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'users.invite', $request, 'users');
        $orgId = (int) $ctx->organizationId;
        $email = (string) $request->post('email', '');
        $fullName = (string) $request->post('full_name', '');
        $rawRoles = $request->post('role_ids', []);
        $roleIds = is_array($rawRoles) ? array_map('intval', $rawRoles) : [(int) $rawRoles];

        try {
            $res = $this->auth->inviteUser($ctx, $orgId, $email, $fullName, $roleIds, $request);
            if ($res['invite_token'] !== null) {
                $this->sessions->flash('invite_notice', 'Invitation created. Share the one-time activation link out-of-band: /accept-invite?token=' . $res['invite_token']);
            } else {
                $this->sessions->flash('success', 'Existing user added to this organization.');
            }
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/admin/users');
    }

    /** @param array<string, string> $params */
    public function updateUserRoles(Request $request, AuthContext $ctx, array $params): Response
    {
        $this->rbac->requirePermission($ctx, 'roles.assign', $request, 'user');
        $orgId = (int) $ctx->organizationId;
        $targetUserId = (int) ($params['id'] ?? 0);

        $membership = $this->users->findMembership($orgId, $targetUserId);
        if ($membership === null) {
            $this->sessions->flash('error', 'User membership not found in this organization.');
            return Response::redirect('/admin/users');
        }

        $rawRoles = $request->post('role_ids', []);
        $roleIds = is_array($rawRoles) ? array_values(array_unique(array_map('intval', $rawRoles))) : [];
        if ($roleIds === []) {
            $this->sessions->flash('error', 'A member must have at least one role.');
            return Response::redirect('/admin/users');
        }

        foreach ($roleIds as $rid) {
            if ($this->rbacRepo->findRoleByIdForOrg($rid, $orgId) === null) {
                $this->sessions->flash('error', 'Invalid role selected for this organization.');
                return Response::redirect('/admin/users');
            }
        }

        try {
            $this->rbac->ensureLastAdminRemains($orgId, $targetUserId, $roleIds, false);
            $oldRoles = $this->rbacRepo->getMembershipRoles((int) $membership['id']);
            $this->rbacRepo->setMembershipRoles((int) $membership['id'], $roleIds, $ctx->userId);

            $this->audit->record(
                $orgId,
                $ctx->userId,
                'user',
                $ctx->roleSnapshot(),
                'rbac',
                'roles.assign',
                'success',
                $request,
                'user',
                (string) $targetUserId,
                null,
                null,
                [
                    'before_roles' => array_column($oldRoles, 'role_key'),
                    'after_role_ids' => $roleIds,
                ],
                null,
                $ctx->sessionRef
            );
            $this->sessions->flash('success', 'User roles updated.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/admin/users');
    }

    /** @param array<string, string> $params */
    public function disableUser(Request $request, AuthContext $ctx, array $params): Response
    {
        $this->rbac->requirePermission($ctx, 'users.disable', $request, 'user');
        $targetUserId = (int) ($params['id'] ?? 0);
        try {
            $this->auth->disableMember($ctx, (int) $ctx->organizationId, $targetUserId, $request);
            $this->sessions->flash('success', 'User disabled and active sessions revoked.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/admin/users');
    }

    /** @param array<string, string> $params */
    public function enableUser(Request $request, AuthContext $ctx, array $params): Response
    {
        $this->rbac->requirePermission($ctx, 'users.update', $request, 'user');
        $targetUserId = (int) ($params['id'] ?? 0);
        try {
            $this->auth->enableMember($ctx, (int) $ctx->organizationId, $targetUserId, $request);
            $this->sessions->flash('success', 'User membership re-enabled.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/admin/users');
    }

    public function rolesIndex(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'roles.read', $request, 'roles');
        $orgId = (int) $ctx->organizationId;
        $roles = $this->rbacRepo->listRolesForOrganization($orgId);
        $permissions = $this->rbacRepo->listAllPermissions();

        $rolePermissions = [];
        foreach ($roles as $r) {
            $rolePermissions[(int) $r['id']] = $this->rbacRepo->getRolePermissionKeys((int) $r['id']);
        }

        return Response::html($this->view->render('admin/roles', [
            'pageTitle' => 'Roles & Permission Matrix',
            'breadcrumbs' => [
                ['label' => 'Administration', 'url' => '/admin/organization'],
                ['label' => 'Users & Roles', 'url' => '/admin/users'],
                ['label' => 'Permission Matrix', 'url' => '/admin/roles'],
            ],
            'roles' => $roles,
            'permissions' => $permissions,
            'rolePermissions' => $rolePermissions,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function createCustomRole(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'roles.manage', $request, 'roles');
        $orgId = (int) $ctx->organizationId;
        $name = trim((string) $request->post('name', ''));
        $description = trim((string) $request->post('description', ''));
        $rawPerms = $request->post('permission_ids', []);
        $permIds = is_array($rawPerms) ? array_map('intval', $rawPerms) : [];

        if (mb_strlen($name) < 2 || mb_strlen($name) > 100) {
            $this->sessions->flash('error', 'Role name must be 2–100 characters.');
            return Response::redirect('/admin/roles');
        }
        $roleKey = 'custom_' . preg_replace('/[^a-z0-9_]+/', '_', strtolower($name)) . '_' . substr(bin2hex(random_bytes(3)), 0, 6);
        $roleId = $this->rbacRepo->createCustomRole($orgId, $roleKey, $name, $description !== '' ? $description : 'Custom organization role');
        $this->rbacRepo->replaceCustomRolePermissions($roleId, $permIds);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'rbac',
            'roles.create_custom',
            'success',
            $request,
            'role',
            (string) $roleId,
            null,
            null,
            ['name' => $name, 'permission_count' => count($permIds)],
            null,
            $ctx->sessionRef
        );

        $this->sessions->flash('success', "Custom role '{$name}' created.");
        return Response::redirect('/admin/roles');
    }
}
