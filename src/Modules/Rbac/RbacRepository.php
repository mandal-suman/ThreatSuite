<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Rbac;

use ThreatSuite\Core\Database;

class RbacRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    public function seedSystemPermissionsAndRoles(): void
    {
        $now = gmdate('Y-m-d H:i:s');

        $this->db->transaction(function (Database $db) use ($now): void {
            foreach (RbacDefinitions::permissions() as $perm) {
                $existing = $db->fetchOne('SELECT id FROM permissions WHERE permission_key = ?', [$perm['key']]);
                if ($existing === null) {
                    $db->execute(
                        'INSERT INTO permissions (permission_key, module_name, action_name, description) VALUES (?, ?, ?, ?)',
                        [$perm['key'], $perm['module'], $perm['action'], $perm['description']]
                    );
                }
            }

            $permRows = $db->fetchAll('SELECT id, permission_key FROM permissions');
            $permMap = [];
            foreach ($permRows as $r) {
                $permMap[(string) $r['permission_key']] = (int) $r['id'];
            }

            foreach (RbacDefinitions::systemRoles() as $roleKey => $roleDef) {
                $roleRow = $db->fetchOne(
                    'SELECT id FROM roles WHERE organization_id IS NULL AND role_key = ?',
                    [$roleKey]
                );
                if ($roleRow === null) {
                    $db->execute(
                        'INSERT INTO roles (organization_id, role_key, name, description, is_system, is_platform_scope, created_at)
                         VALUES (NULL, ?, ?, ?, 1, ?, ?)',
                        [$roleKey, $roleDef['name'], $roleDef['description'], $roleDef['is_platform_scope'] ? 1 : 0, $now]
                    );
                    $roleId = (int) $db->lastInsertId();
                } else {
                    $roleId = (int) $roleRow['id'];
                }

                foreach ($roleDef['permissions'] as $permKey) {
                    if (!isset($permMap[$permKey])) {
                        continue;
                    }
                    $db->execute(
                        'INSERT IGNORE INTO role_permissions (role_id, permission_id) VALUES (?, ?)',
                        [$roleId, $permMap[$permKey]]
                    );
                }
            }
        });
    }

    /** @return list<array<string, mixed>> */
    public function listAllPermissions(): array
    {
        return $this->db->fetchAll('SELECT * FROM permissions ORDER BY module_name ASC, permission_key ASC');
    }

    /** @return list<array<string, mixed>> */
    public function listRolesForOrganization(int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT r.*,
                    (SELECT COUNT(*) FROM role_permissions rp WHERE rp.role_id = r.id) AS permission_count
             FROM roles r
             WHERE (r.organization_id IS NULL AND r.is_platform_scope = 0) OR r.organization_id = ?
             ORDER BY r.is_system DESC, r.name ASC',
            [$organizationId]
        );
    }

    /** @return array<string, mixed>|null */
    public function findRoleByKeyForOrg(string $roleKey, ?int $organizationId): ?array
    {
        if ($organizationId === null) {
            return $this->db->fetchOne('SELECT * FROM roles WHERE organization_id IS NULL AND role_key = ? LIMIT 1', [$roleKey]);
        }
        return $this->db->fetchOne(
            'SELECT * FROM roles WHERE role_key = ? AND (organization_id = ? OR (organization_id IS NULL AND is_platform_scope = 0)) LIMIT 1',
            [$roleKey, $organizationId]
        );
    }

    /** @return array<string, mixed>|null */
    public function findRoleByIdForOrg(int $roleId, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            'SELECT * FROM roles WHERE id = ? AND (organization_id = ? OR (organization_id IS NULL AND is_platform_scope = 0)) LIMIT 1',
            [$roleId, $organizationId]
        );
    }

    /** @return list<string> */
    public function getRolePermissionKeys(int $roleId): array
    {
        $rows = $this->db->fetchAll(
            'SELECT p.permission_key
             FROM role_permissions rp
             INNER JOIN permissions p ON p.id = rp.permission_id
             WHERE rp.role_id = ?
             ORDER BY p.permission_key ASC',
            [$roleId]
        );
        return array_map(static fn (array $r): string => (string) $r['permission_key'], $rows);
    }

    /** @param list<int> $permissionIds */
    public function replaceCustomRolePermissions(int $roleId, array $permissionIds): void
    {
        $this->db->transaction(function (Database $db) use ($roleId, $permissionIds): void {
            $db->execute('DELETE FROM role_permissions WHERE role_id = ?', [$roleId]);
            foreach ($permissionIds as $pid) {
                $db->execute(
                    'INSERT IGNORE INTO role_permissions (role_id, permission_id) VALUES (?, ?)',
                    [$roleId, $pid]
                );
            }
        });
    }

    public function createCustomRole(int $organizationId, string $roleKey, string $name, string $description): int
    {
        $this->db->execute(
            'INSERT INTO roles (organization_id, role_key, name, description, is_system, is_platform_scope, created_at)
             VALUES (?, ?, ?, ?, 0, 0, ?)',
            [$organizationId, $roleKey, $name, $description, gmdate('Y-m-d H:i:s')]
        );
        return (int) $this->db->lastInsertId();
    }

    /** @return list<array<string, mixed>> */
    public function getMembershipRoles(int $membershipId): array
    {
        return $this->db->fetchAll(
            'SELECT r.id, r.role_key, r.name, r.is_system, r.is_platform_scope
             FROM membership_roles mr
             INNER JOIN roles r ON r.id = mr.role_id
             WHERE mr.membership_id = ?',
            [$membershipId]
        );
    }

    /** @return list<string> */
    public function getEffectivePermissionsForMembership(int $membershipId): array
    {
        $rows = $this->db->fetchAll(
            'SELECT DISTINCT p.permission_key
             FROM membership_roles mr
             INNER JOIN role_permissions rp ON rp.role_id = mr.role_id
             INNER JOIN permissions p ON p.id = rp.permission_id
             WHERE mr.membership_id = ?
             ORDER BY p.permission_key ASC',
            [$membershipId]
        );
        return array_map(static fn (array $r): string => (string) $r['permission_key'], $rows);
    }

    /** @param list<int> $roleIds */
    public function setMembershipRoles(int $membershipId, array $roleIds, int $actorUserId): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->transaction(function (Database $db) use ($membershipId, $roleIds, $actorUserId, $now): void {
            $db->execute('DELETE FROM membership_roles WHERE membership_id = ?', [$membershipId]);
            foreach ($roleIds as $roleId) {
                $db->execute(
                    'INSERT INTO membership_roles (membership_id, role_id, assigned_by, assigned_at) VALUES (?, ?, ?, ?)',
                    [$membershipId, $roleId, $actorUserId, $now]
                );
            }
        });
    }

    public function countActiveOrgAdmins(int $organizationId, ?int $excludeUserId = null): int
    {
        $sql = "SELECT COUNT(DISTINCT om.user_id) AS cnt
                FROM organization_memberships om
                INNER JOIN users u ON u.id = om.user_id
                INNER JOIN membership_roles mr ON mr.membership_id = om.id
                INNER JOIN roles r ON r.id = mr.role_id
                WHERE om.organization_id = ?
                  AND om.membership_status = 'active'
                  AND u.status = 'active'
                  AND r.role_key = 'org_admin'";
        $params = [$organizationId];
        if ($excludeUserId !== null) {
            $sql .= ' AND om.user_id != ?';
            $params[] = $excludeUserId;
        }
        $row = $this->db->fetchOne($sql, $params);
        return (int) ($row['cnt'] ?? 0);
    }

    /** @return list<array<string, mixed>> */
    public function listUserOrganizations(int $userId): array
    {
        return $this->db->fetchAll(
            "SELECT o.id, o.org_uid, o.name, o.slug, o.timezone, o.status, om.id AS membership_id, om.membership_status
             FROM organization_memberships om
             INNER JOIN organizations o ON o.id = om.organization_id
             WHERE om.user_id = ? AND om.membership_status = 'active' AND o.status = 'active'
             ORDER BY o.name ASC",
            [$userId]
        );
    }

    /** @return array<string, mixed>|null */
    public function findActiveMembership(int $userId, int $organizationId): ?array
    {
        return $this->db->fetchOne(
            "SELECT om.*, o.name AS org_name, o.slug AS org_slug, o.timezone AS org_timezone, o.status AS org_status
             FROM organization_memberships om
             INNER JOIN organizations o ON o.id = om.organization_id
             WHERE om.user_id = ? AND om.organization_id = ? AND om.membership_status = 'active'
             LIMIT 1",
            [$userId, $organizationId]
        );
    }
}
