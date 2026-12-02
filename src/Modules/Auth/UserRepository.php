<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Auth;

use ThreatSuite\Core\Database;

class UserRepository
{
    public function __construct(private readonly Database $db)
    {
    }

    /** @return array<string, mixed>|null */
    public function findByEmail(string $email): ?array
    {
        return $this->db->fetchOne('SELECT * FROM users WHERE email = ? LIMIT 1', [strtolower(trim($email))]);
    }

    /** @return array<string, mixed>|null */
    public function findById(int $id): ?array
    {
        return $this->db->fetchOne('SELECT * FROM users WHERE id = ? LIMIT 1', [$id]);
    }

    /** @param array<string, mixed> $data */
    public function createUser(array $data): int
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'INSERT INTO users (user_uid, full_name, email, password_hash, status, is_platform_owner, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $data['user_uid'],
                $data['full_name'],
                strtolower(trim((string) $data['email'])),
                $data['password_hash'],
                $data['status'] ?? 'active',
                ($data['is_platform_owner'] ?? false) ? 1 : 0,
                $now,
                $now,
            ]
        );
        return (int) $this->db->lastInsertId();
    }

    public function createMembership(int $organizationId, int $userId, string $status = 'active'): int
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'INSERT INTO organization_memberships (organization_id, user_id, membership_status, joined_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)',
            [$organizationId, $userId, $status, $status === 'active' ? $now : null, $now, $now]
        );
        return (int) $this->db->lastInsertId();
    }

    /** @return array<string, mixed>|null */
    public function findMembership(int $organizationId, int $userId): ?array
    {
        return $this->db->fetchOne(
            'SELECT * FROM organization_memberships WHERE organization_id = ? AND user_id = ? LIMIT 1',
            [$organizationId, $userId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listOrganizationUsers(int $organizationId): array
    {
        return $this->db->fetchAll(
            'SELECT u.id, u.user_uid, u.full_name, u.email, u.status AS user_status, u.last_login_at, u.last_login_ip,
                    om.id AS membership_id, om.membership_status, om.joined_at, om.last_active_at,
                    GROUP_CONCAT(r.name ORDER BY r.name SEPARATOR ", ") AS role_names,
                    GROUP_CONCAT(r.id ORDER BY r.id SEPARATOR ",") AS role_ids
             FROM organization_memberships om
             INNER JOIN users u ON u.id = om.user_id
             LEFT JOIN membership_roles mr ON mr.membership_id = om.id
             LEFT JOIN roles r ON r.id = mr.role_id
             WHERE om.organization_id = ?
             GROUP BY u.id, om.id
             ORDER BY u.full_name ASC',
            [$organizationId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listActiveAnalystsForOrg(int $organizationId): array
    {
        return $this->db->fetchAll(
            "SELECT u.id, u.full_name, u.email
             FROM organization_memberships om
             INNER JOIN users u ON u.id = om.user_id
             WHERE om.organization_id = ? AND om.membership_status = 'active' AND u.status = 'active'
             ORDER BY u.full_name ASC",
            [$organizationId]
        );
    }

    public function recordLoginAttempt(string $email, string $ip, bool $succeeded): void
    {
        $this->db->execute(
            'INSERT INTO login_attempts (email, ip_address, succeeded, attempted_at) VALUES (?, ?, ?, ?)',
            [strtolower(trim($email)), $ip, $succeeded ? 1 : 0, gmdate('Y-m-d H:i:s')]
        );
    }

    public function countRecentFailures(string $email, string $ip, int $windowMinutes): int
    {
        $cutoff = gmdate('Y-m-d H:i:s', time() - ($windowMinutes * 60));
        $row = $this->db->fetchOne(
            'SELECT COUNT(*) AS cnt FROM login_attempts
             WHERE succeeded = 0 AND attempted_at >= ? AND (email = ? OR ip_address = ?)',
            [$cutoff, strtolower(trim($email)), $ip]
        );
        return (int) ($row['cnt'] ?? 0);
    }

    public function markLoginSuccess(int $userId, string $ip): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            'UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = ?, last_login_ip = ?, updated_at = ? WHERE id = ?',
            [$now, $ip, $now, $userId]
        );
    }

    public function incrementFailedLogin(int $userId, int $maxAttempts, int $lockMinutes): void
    {
        $user = $this->findById($userId);
        if ($user === null) {
            return;
        }
        $count = ((int) $user['failed_login_count']) + 1;
        $lockedUntil = $count >= $maxAttempts ? gmdate('Y-m-d H:i:s', time() + ($lockMinutes * 60)) : null;
        $this->db->execute(
            'UPDATE users SET failed_login_count = ?, locked_until = ?, updated_at = ? WHERE id = ?',
            [$count, $lockedUntil, gmdate('Y-m-d H:i:s'), $userId]
        );
    }

    public function updatePasswordHash(int $userId, string $hash): void
    {
        $this->db->execute(
            'UPDATE users SET password_hash = ?, failed_login_count = 0, locked_until = NULL, updated_at = ? WHERE id = ?',
            [$hash, gmdate('Y-m-d H:i:s'), $userId]
        );
    }

    public function activateUserAndMembership(int $userId, string $fullName, string $passwordHash, ?int $organizationId): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->execute(
            "UPDATE users SET full_name = ?, password_hash = ?, status = 'active', updated_at = ? WHERE id = ?",
            [$fullName, $passwordHash, $now, $userId]
        );
        if ($organizationId !== null) {
            $this->db->execute(
                "UPDATE organization_memberships SET membership_status = 'active', joined_at = COALESCE(joined_at, ?), updated_at = ?
                 WHERE organization_id = ? AND user_id = ?",
                [$now, $now, $organizationId, $userId]
            );
        }
    }

    public function setMembershipStatus(int $organizationId, int $userId, string $status): void
    {
        $this->db->execute(
            'UPDATE organization_memberships SET membership_status = ?, updated_at = ? WHERE organization_id = ? AND user_id = ?',
            [$status, gmdate('Y-m-d H:i:s'), $organizationId, $userId]
        );
    }

    public function createToken(int $userId, ?int $organizationId, string $type, string $tokenHash, string $expiresAt): void
    {
        $this->db->execute(
            'INSERT INTO user_tokens (user_id, organization_id, token_type, token_hash, expires_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?)',
            [$userId, $organizationId, $type, $tokenHash, $expiresAt, gmdate('Y-m-d H:i:s')]
        );
    }

    /** @return array<string, mixed>|null */
    public function findValidToken(string $rawToken, string $type): ?array
    {
        $hash = hash('sha256', $rawToken);
        return $this->db->fetchOne(
            'SELECT * FROM user_tokens WHERE token_hash = ? AND token_type = ? AND used_at IS NULL AND expires_at > ? LIMIT 1',
            [$hash, $type, gmdate('Y-m-d H:i:s')]
        );
    }

    public function markTokenUsed(int $tokenId): void
    {
        $this->db->execute('UPDATE user_tokens SET used_at = ? WHERE id = ?', [gmdate('Y-m-d H:i:s'), $tokenId]);
    }
}
