<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Auth;

use ThreatSuite\Core\Config;
use ThreatSuite\Core\Exceptions\AuthenticationException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacRepository;
use ThreatSuite\Modules\Rbac\RbacService;

class AuthService
{
    public function __construct(
        private readonly UserRepository $users,
        private readonly RbacRepository $rbacRepo,
        private readonly RbacService $rbacService,
        private readonly PasswordPolicy $passwordPolicy,
        private readonly SessionManager $sessions,
        private readonly AuditService $audit,
        private readonly Config $config
    ) {
    }

    /** @return array{user_id: int} */
    public function login(string $email, string $password, Request $request): array
    {
        $normalizedEmail = strtolower(trim($email));
        $ip = $request->ip();

        $maxAttempts = (int) $this->config->get('security.throttling.max_attempts', 5);
        $windowMinutes = (int) $this->config->get('security.throttling.window_minutes', 15);
        $lockMinutes = (int) $this->config->get('security.throttling.lock_minutes', 15);

        $recentFailures = $this->users->countRecentFailures($normalizedEmail, $ip, $windowMinutes);
        if ($recentFailures >= $maxAttempts) {
            $this->audit->record(
                null,
                null,
                'user',
                'unauthenticated',
                'authentication',
                'auth.login_throttled',
                'denied',
                $request,
                'user',
                null,
                null,
                null,
                ['email_domain' => explode('@', $normalizedEmail)[1] ?? ''],
                'RATE_LIMITED'
            );
            throw new AuthenticationException('Too many failed sign-in attempts. Please wait before trying again.', 'RATE_LIMITED');
        }

        $user = $this->users->findByEmail($normalizedEmail);
        if ($user === null || !$this->passwordPolicy->verify($password, (string) $user['password_hash'])) {
            $this->users->recordLoginAttempt($normalizedEmail, $ip, false);
            if ($user !== null) {
                $this->users->incrementFailedLogin((int) $user['id'], $maxAttempts, $lockMinutes);
            }
            $this->audit->record(
                null,
                $user !== null ? (int) $user['id'] : null,
                'user',
                'unauthenticated',
                'authentication',
                'auth.login_failed',
                'failure',
                $request,
                'user',
                $user !== null ? (string) $user['id'] : null,
                null,
                null,
                null,
                'INVALID_CREDENTIALS'
            );
            throw new AuthenticationException('Invalid email address or password.', 'INVALID_CREDENTIALS');
        }

        $userId = (int) $user['id'];
        if ($user['locked_until'] !== null && strtotime((string) $user['locked_until'] . ' UTC') > time()) {
            $this->audit->record(
                null,
                $userId,
                'user',
                'unauthenticated',
                'authentication',
                'auth.login_locked',
                'denied',
                $request,
                'user',
                (string) $userId,
                null,
                null,
                null,
                'ACCOUNT_LOCKED_TEMPORARY'
            );
            throw new AuthenticationException('Account is temporarily locked due to repeated failed attempts.', 'ACCOUNT_LOCKED');
        }

        if ($user['status'] !== 'active') {
            $this->audit->record(
                null,
                $userId,
                'user',
                'unauthenticated',
                'authentication',
                'auth.login_inactive',
                'denied',
                $request,
                'user',
                (string) $userId,
                null,
                null,
                ['account_status' => $user['status']],
                'ACCOUNT_INACTIVE'
            );
            throw new AuthenticationException('This account is not active. Contact your organization administrator.', 'ACCOUNT_INACTIVE');
        }

        $orgs = $this->rbacRepo->listUserOrganizations($userId);
        $isPlatformOwner = ((int) $user['is_platform_owner']) === 1;
        if ($orgs === [] && !$isPlatformOwner) {
            throw new AuthenticationException('No active organization membership is available for this account.', 'ORG_UNAVAILABLE');
        }

        $defaultOrgId = $orgs !== [] ? (int) $orgs[0]['id'] : null;

        if ($this->passwordPolicy->needsRehash((string) $user['password_hash'])) {
            $this->users->updatePasswordHash($userId, $this->passwordPolicy->hash($password));
        }

        $previousIp = (string) ($user['last_login_ip'] ?? '');
        $isNewIp = $previousIp !== '' && $previousIp !== $ip;

        $this->users->recordLoginAttempt($normalizedEmail, $ip, true);
        $this->users->markLoginSuccess($userId, $ip);

        $sessionRef = $this->sessions->createAuthenticatedSession(
            $userId,
            $defaultOrgId,
            $ip,
            $request->userAgent()
        );

        $this->audit->record(
            $defaultOrgId,
            $userId,
            'user',
            $isPlatformOwner ? 'platform_owner' : 'member',
            'authentication',
            $isNewIp ? 'auth.login_new_ip' : 'auth.login_success',
            'success',
            $request,
            'user',
            (string) $userId,
            null,
            null,
            ['new_ip' => $isNewIp],
            null,
            $sessionRef
        );

        return ['user_id' => $userId];
    }

    public function requestPasswordReset(string $email, Request $request): ?string
    {
        $user = $this->users->findByEmail($email);
        if ($user === null || $user['status'] === 'disabled') {
            $this->audit->record(
                null,
                null,
                'user',
                'unauthenticated',
                'authentication',
                'auth.password_reset_requested',
                'success',
                $request,
                'user',
                null,
                null,
                null,
                ['account_matched' => false]
            );
            return null;
        }

        $rawToken = bin2hex(random_bytes(32));
        $ttlMinutes = (int) $this->config->get('security.tokens.reset_ttl_minutes', 30);
        $expiresAt = gmdate('Y-m-d H:i:s', time() + ($ttlMinutes * 60));

        $this->users->createToken((int) $user['id'], null, 'password_reset', hash('sha256', $rawToken), $expiresAt);

        $this->audit->record(
            null,
            (int) $user['id'],
            'user',
            'unauthenticated',
            'authentication',
            'auth.password_reset_requested',
            'success',
            $request,
            'user',
            (string) $user['id'],
            null,
            null,
            ['account_matched' => true]
        );

        return $rawToken;
    }

    public function completePasswordReset(string $rawToken, string $newPassword, Request $request): void
    {
        $tokenRow = $this->users->findValidToken($rawToken, 'password_reset');
        if ($tokenRow === null) {
            throw new ValidationException('Password reset token is invalid or expired.');
        }

        $user = $this->users->findById((int) $tokenRow['user_id']);
        if ($user === null) {
            throw new ValidationException('Account not found.');
        }

        $this->passwordPolicy->validate($newPassword, (string) $user['email']);
        $hash = $this->passwordPolicy->hash($newPassword);

        $this->users->updatePasswordHash((int) $user['id'], $hash);
        $this->users->markTokenUsed((int) $tokenRow['id']);
        $this->sessions->revokeAllForUser((int) $user['id'], 'password_reset');

        $this->audit->record(
            null,
            (int) $user['id'],
            'user',
            'unauthenticated',
            'authentication',
            'auth.password_reset_completed',
            'success',
            $request,
            'user',
            (string) $user['id']
        );
    }

    /** @param list<int> $roleIds
     *  @return array{user_id: int, invite_token: ?string}
     */
    public function inviteUser(AuthContext $ctx, int $organizationId, string $email, string $fullName, array $roleIds, Request $request): array
    {
        $cleanEmail = strtolower(trim($email));
        $cleanName = trim($fullName);
        if (filter_var($cleanEmail, FILTER_VALIDATE_EMAIL) === false) {
            throw new ValidationException('Enter a valid email address.', ['email' => 'Valid email address required.']);
        }
        if (mb_strlen($cleanName) < 2 || mb_strlen($cleanName) > 160) {
            throw new ValidationException('Enter user full name (2–160 characters).', ['full_name' => 'Full name must be 2–160 characters.']);
        }
        if ($roleIds === []) {
            throw new ValidationException('Assign at least one organization role.', ['roles' => 'Select at least one role.']);
        }

        // Validate all roles belong to this org or non-platform system roles
        $validRoleIds = [];
        foreach ($roleIds as $rid) {
            $role = $this->rbacRepo->findRoleByIdForOrg((int) $rid, $organizationId);
            if ($role === null) {
                throw new ValidationException('Invalid role selection.', ['roles' => 'One or more selected roles are invalid for this organization.']);
            }
            $validRoleIds[] = (int) $role['id'];
        }

        $existing = $this->users->findByEmail($cleanEmail);
        $inviteToken = null;
        if ($existing === null) {
            $placeholderHash = $this->passwordPolicy->hash(bin2hex(random_bytes(24)));
            $userId = $this->users->createUser([
                'user_uid' => AuditService::uuidV4(),
                'full_name' => $cleanName,
                'email' => $cleanEmail,
                'password_hash' => $placeholderHash,
                'status' => 'invited',
                'is_platform_owner' => false,
            ]);
            $membershipId = $this->users->createMembership($organizationId, $userId, 'invited');
            $inviteToken = bin2hex(random_bytes(32));
            $ttlHours = (int) $this->config->get('security.tokens.invite_ttl_hours', 48);
            $this->users->createToken(
                $userId,
                $organizationId,
                'invite',
                hash('sha256', $inviteToken),
                gmdate('Y-m-d H:i:s', time() + ($ttlHours * 3600))
            );
        } else {
            $userId = (int) $existing['id'];
            $membership = $this->users->findMembership($organizationId, $userId);
            if ($membership !== null) {
                throw new ValidationException('User is already a member of this organization.', ['email' => 'User already exists in this organization.']);
            }
            $membershipId = $this->users->createMembership($organizationId, $userId, 'active');
        }

        $this->rbacRepo->setMembershipRoles($membershipId, $validRoleIds, $ctx->userId);

        $this->audit->record(
            $organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'user_management',
            'users.invite',
            'success',
            $request,
            'user',
            (string) $userId,
            null,
            null,
            ['role_ids' => $validRoleIds, 'invited_new_user' => $inviteToken !== null],
            null,
            $ctx->sessionRef
        );

        return ['user_id' => $userId, 'invite_token' => $inviteToken];
    }

    public function acceptInvite(string $rawToken, string $fullName, string $password, Request $request): void
    {
        $tokenRow = $this->users->findValidToken($rawToken, 'invite');
        if ($tokenRow === null) {
            throw new ValidationException('Invitation token is invalid or expired.');
        }

        $user = $this->users->findById((int) $tokenRow['user_id']);
        if ($user === null) {
            throw new ValidationException('Invited account not found.');
        }

        $cleanName = trim($fullName);
        if (mb_strlen($cleanName) < 2) {
            throw new ValidationException('Full name is required.', ['full_name' => 'Enter your full name.']);
        }
        $this->passwordPolicy->validate($password, (string) $user['email']);

        $orgId = $tokenRow['organization_id'] !== null ? (int) $tokenRow['organization_id'] : null;
        $this->users->activateUserAndMembership(
            (int) $user['id'],
            $cleanName,
            $this->passwordPolicy->hash($password),
            $orgId
        );
        $this->users->markTokenUsed((int) $tokenRow['id']);

        $this->audit->record(
            $orgId,
            (int) $user['id'],
            'user',
            'invited',
            'authentication',
            'auth.invite_accepted',
            'success',
            $request,
            'user',
            (string) $user['id']
        );
    }

    public function disableMember(AuthContext $ctx, int $organizationId, int $targetUserId, Request $request): void
    {
        $membership = $this->users->findMembership($organizationId, $targetUserId);
        if ($membership === null) {
            throw new ValidationException('Organization member not found.');
        }

        $this->rbacService->ensureLastAdminRemains($organizationId, $targetUserId, [], true);
        $this->users->setMembershipStatus($organizationId, $targetUserId, 'disabled');
        $revoked = $this->sessions->revokeAllForUser($targetUserId, 'membership_disabled');

        $this->audit->record(
            $organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'user_management',
            'users.disable',
            'success',
            $request,
            'user',
            (string) $targetUserId,
            null,
            null,
            ['revoked_sessions' => $revoked],
            null,
            $ctx->sessionRef
        );
    }

    public function enableMember(AuthContext $ctx, int $organizationId, int $targetUserId, Request $request): void
    {
        $membership = $this->users->findMembership($organizationId, $targetUserId);
        if ($membership === null) {
            throw new ValidationException('Organization member not found.');
        }
        $this->users->setMembershipStatus($organizationId, $targetUserId, 'active');

        $this->audit->record(
            $organizationId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'user_management',
            'users.enable',
            'success',
            $request,
            'user',
            (string) $targetUserId,
            null,
            null,
            null,
            null,
            $ctx->sessionRef
        );
    }
}
