<?php

declare(strict_types=1);

namespace ThreatSuite\Core;

final class SessionManager
{
    /** @param array<string, mixed> $config */
    public function __construct(
        private readonly Database $db,
        private readonly array $config
    ) {
    }

    public function start(bool $isHttps = false): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        $cookieSecure = (bool) ($this->config['cookie_secure'] ?? false) || $isHttps;
        $sameSite = (string) ($this->config['cookie_samesite'] ?? 'Lax');
        $cookieName = (string) ($this->config['cookie_name'] ?? 'TS_SESSION');

        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.cookie_httponly', '1');

        session_name($cookieName);
        session_set_cookie_params([
            'lifetime' => 0,
            'path' => '/',
            'domain' => '',
            'secure' => $cookieSecure,
            'httponly' => true,
            'samesite' => $sameSite,
        ]);

        session_start();
    }

    public function currentSessionHash(): string
    {
        $id = session_id();
        return $id !== '' ? hash('sha256', $id) : '';
    }

    public function createAuthenticatedSession(
        int $userId,
        ?int $organizationId,
        string $ip,
        string $userAgent
    ): string {
        session_regenerate_id(true);
        $sessionHash = $this->currentSessionHash();
        $sessionRef = substr($sessionHash, 0, 16);

        $now = gmdate('Y-m-d H:i:s');
        $idleMinutes = max(5, (int) ($this->config['idle_minutes'] ?? 30));
        $absoluteHours = max(1, (int) ($this->config['absolute_hours'] ?? 12));

        $idleExpiresAt = gmdate('Y-m-d H:i:s', time() + ($idleMinutes * 60));
        $absoluteExpiresAt = gmdate('Y-m-d H:i:s', time() + ($absoluteHours * 3600));

        $this->db->execute(
            'INSERT INTO user_sessions (
                session_token_hash, session_ref, user_id, organization_id, ip_address, user_agent,
                created_at, last_seen_at, idle_expires_at, absolute_expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $sessionHash,
                $sessionRef,
                $userId,
                $organizationId,
                $ip,
                mb_substr($userAgent, 0, 512),
                $now,
                $now,
                $idleExpiresAt,
                $absoluteExpiresAt,
            ]
        );

        $_SESSION['user_id'] = $userId;
        $_SESSION['organization_id'] = $organizationId;
        $_SESSION['session_ref'] = $sessionRef;

        return $sessionRef;
    }

    /** @return array<string, mixed>|null */
    public function validateActiveSession(): ?array
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return null;
        }
        $userId = $_SESSION['user_id'] ?? null;
        if (!is_int($userId) && !ctype_digit((string) $userId)) {
            return null;
        }
        $hash = $this->currentSessionHash();
        if ($hash === '') {
            return null;
        }

        $row = $this->db->fetchOne(
            'SELECT s.*, u.status AS user_status, u.email, u.full_name, u.is_platform_owner
             FROM user_sessions s
             INNER JOIN users u ON u.id = s.user_id
             WHERE s.session_token_hash = ? AND s.user_id = ? LIMIT 1',
            [$hash, (int) $userId]
        );

        if ($row === null || $row['revoked_at'] !== null) {
            $this->destroyLocalSession();
            return null;
        }

        if ($row['user_status'] !== 'active') {
            $this->revokeByHash($hash, 'user_inactive');
            $this->destroyLocalSession();
            return null;
        }

        $nowTs = time();
        $idleTs = strtotime((string) $row['idle_expires_at'] . ' UTC');
        $absTs = strtotime((string) $row['absolute_expires_at'] . ' UTC');

        if ($idleTs === false || $absTs === false || $nowTs > $idleTs || $nowTs > $absTs) {
            $this->revokeByHash($hash, 'session_expired');
            $this->destroyLocalSession();
            return null;
        }

        // Slide idle expiration
        $idleMinutes = max(5, (int) ($this->config['idle_minutes'] ?? 30));
        $newIdle = gmdate('Y-m-d H:i:s', min($absTs, $nowTs + ($idleMinutes * 60)));
        $this->db->execute(
            'UPDATE user_sessions SET last_seen_at = ?, idle_expires_at = ? WHERE id = ?',
            [gmdate('Y-m-d H:i:s'), $newIdle, (int) $row['id']]
        );

        $_SESSION['organization_id'] = $row['organization_id'] !== null ? (int) $row['organization_id'] : null;
        return $row;
    }

    public function switchOrganization(int $newOrgId): string
    {
        $oldHash = $this->currentSessionHash();
        session_regenerate_id(true);
        $newHash = $this->currentSessionHash();
        $newRef = substr($newHash, 0, 16);

        $this->db->execute(
            'UPDATE user_sessions SET session_token_hash = ?, session_ref = ?, organization_id = ?, last_seen_at = ?
             WHERE session_token_hash = ? AND revoked_at IS NULL',
            [$newHash, $newRef, $newOrgId, gmdate('Y-m-d H:i:s'), $oldHash]
        );

        $_SESSION['organization_id'] = $newOrgId;
        $_SESSION['session_ref'] = $newRef;
        return $newRef;
    }

    public function logout(): void
    {
        $hash = $this->currentSessionHash();
        if ($hash !== '') {
            $this->revokeByHash($hash, 'user_logout');
        }
        $this->destroyLocalSession();
    }

    public function revokeByHash(string $sessionHash, string $reason = 'revoked'): void
    {
        $this->db->execute(
            'UPDATE user_sessions SET revoked_at = ?, revoke_reason = ? WHERE session_token_hash = ? AND revoked_at IS NULL',
            [gmdate('Y-m-d H:i:s'), $reason, $sessionHash]
        );
    }

    public function revokeByIdForUser(int $sessionId, int $userId, string $reason = 'user_revoked'): bool
    {
        $affected = $this->db->execute(
            'UPDATE user_sessions SET revoked_at = ?, revoke_reason = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL',
            [gmdate('Y-m-d H:i:s'), $reason, $sessionId, $userId]
        );
        return $affected > 0;
    }

    public function revokeAllForUser(int $userId, string $reason = 'admin_revoked', ?string $exceptHash = null): int
    {
        if ($exceptHash !== null) {
            return $this->db->execute(
                'UPDATE user_sessions SET revoked_at = ?, revoke_reason = ? WHERE user_id = ? AND session_token_hash != ? AND revoked_at IS NULL',
                [gmdate('Y-m-d H:i:s'), $reason, $userId, $exceptHash]
            );
        }
        return $this->db->execute(
            'UPDATE user_sessions SET revoked_at = ?, revoke_reason = ? WHERE user_id = ? AND revoked_at IS NULL',
            [gmdate('Y-m-d H:i:s'), $reason, $userId]
        );
    }

    /** @return list<array<string, mixed>> */
    public function listActiveForUser(int $userId): array
    {
        return $this->db->fetchAll(
            'SELECT id, session_ref, organization_id, ip_address, user_agent, created_at, last_seen_at, idle_expires_at, absolute_expires_at,
                    (session_token_hash = ?) AS is_current
             FROM user_sessions
             WHERE user_id = ? AND revoked_at IS NULL AND absolute_expires_at > ?
             ORDER BY last_seen_at DESC',
            [$this->currentSessionHash(), $userId, gmdate('Y-m-d H:i:s')]
        );
    }

    public function flash(string $key, mixed $value = null): mixed
    {
        if ($value !== null) {
            $_SESSION['_ts_flash'][$key] = $value;
            return null;
        }
        $val = $_SESSION['_ts_flash'][$key] ?? null;
        unset($_SESSION['_ts_flash'][$key]);
        return $val;
    }

    public function destroyLocalSession(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return;
        }
        $_SESSION = [];
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            [
                'expires' => time() - 42000,
                'path' => $params['path'],
                'domain' => $params['domain'],
                'secure' => (bool) $params['secure'],
                'httponly' => (bool) $params['httponly'],
                'samesite' => $params['samesite'] ?? 'Lax',
            ]
        );
        session_destroy();
    }
}
