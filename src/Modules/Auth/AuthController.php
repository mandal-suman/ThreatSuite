<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Auth;

use ThreatSuite\Core\Exceptions\AuthenticationException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Organization\OrganizationRepository;
use ThreatSuite\Modules\Organization\OrganizationService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacRepository;

final class AuthController
{
    public function __construct(
        private readonly AuthService $auth,
        private readonly UserRepository $users,
        private readonly OrganizationRepository $orgs,
        private readonly OrganizationService $orgService,
        private readonly RbacRepository $rbacRepo,
        private readonly PasswordPolicy $passwordPolicy,
        private readonly SessionManager $sessions,
        private readonly AuditService $audit,
        private readonly View $view
    ) {
    }

    public function showLogin(Request $request): Response
    {
        if ($this->orgs->countOrganizations() === 0) {
            return Response::redirect('/setup');
        }
        return Response::html($this->view->render('auth/login', [
            'pageTitle' => 'Sign in — ThreatSuite',
            'error' => $this->sessions->flash('error'),
            'success' => $this->sessions->flash('success'),
        ], 'layouts/auth'));
    }

    public function handleLogin(Request $request): Response
    {
        $email = (string) $request->post('email', '');
        $password = (string) $request->post('password', '');

        try {
            $this->auth->login($email, $password, $request);
            return Response::redirect('/dashboard');
        } catch (AuthenticationException $e) {
            return Response::html($this->view->render('auth/login', [
                'pageTitle' => 'Sign in — ThreatSuite',
                'error' => $e->getMessage(),
                'oldEmail' => $email,
            ], 'layouts/auth'), 401);
        }
    }

    public function logout(Request $request, ?AuthContext $ctx = null): Response
    {
        if ($ctx !== null) {
            $this->audit->record(
                $ctx->organizationId,
                $ctx->userId,
                'user',
                $ctx->roleSnapshot(),
                'authentication',
                'auth.logout',
                'success',
                $request,
                'user',
                (string) $ctx->userId,
                null,
                null,
                null,
                null,
                $ctx->sessionRef
            );
        }
        $this->sessions->logout();
        return Response::redirect('/login');
    }

    public function showFirstRunSetup(Request $request): Response
    {
        if ($this->orgs->countOrganizations() > 0) {
            return Response::redirect('/login');
        }
        return Response::html($this->view->render('auth/setup', [
            'pageTitle' => 'First-Run Organization Setup — ThreatSuite',
            'timezones' => \DateTimeZone::listIdentifiers(),
            'error' => null,
            'errors' => [],
            'old' => [],
        ], 'layouts/auth'));
    }

    public function handleFirstRunSetup(Request $request): Response
    {
        if ($this->orgs->countOrganizations() > 0) {
            return Response::redirect('/login');
        }

        $old = [
            'org_name' => trim((string) $request->post('org_name', '')),
            'org_slug' => strtolower(trim((string) $request->post('org_slug', ''))),
            'contact_email' => trim((string) $request->post('contact_email', '')),
            'timezone' => trim((string) $request->post('timezone', 'UTC')),
            'admin_name' => trim((string) $request->post('admin_name', '')),
            'admin_email' => strtolower(trim((string) $request->post('admin_email', ''))),
        ];
        $password = (string) $request->post('admin_password', '');

        try {
            $this->rbacRepo->seedSystemPermissionsAndRoles();
            $this->passwordPolicy->validate($password, $old['admin_email']);

            if (filter_var($old['admin_email'], FILTER_VALIDATE_EMAIL) === false) {
                throw new ValidationException('Enter a valid administrator email.', ['admin_email' => 'Valid email required.']);
            }
            if (mb_strlen($old['admin_name']) < 2) {
                throw new ValidationException('Enter administrator full name.', ['admin_name' => 'Full name required.']);
            }

            $orgId = $this->orgService->createOrganization([
                'name' => $old['org_name'],
                'slug' => $old['org_slug'],
                'contact_email' => $old['contact_email'] !== '' ? $old['contact_email'] : $old['admin_email'],
                'timezone' => $old['timezone'],
                'locale' => 'en_US',
            ], null, $request);

            $userId = $this->users->createUser([
                'user_uid' => AuditService::uuidV4(),
                'full_name' => $old['admin_name'],
                'email' => $old['admin_email'],
                'password_hash' => $this->passwordPolicy->hash($password),
                'status' => 'active',
                'is_platform_owner' => true,
            ]);

            $membershipId = $this->users->createMembership($orgId, $userId, 'active');
            $orgAdminRole = $this->rbacRepo->findRoleByKeyForOrg('org_admin', $orgId);
            if ($orgAdminRole !== null) {
                $this->rbacRepo->setMembershipRoles($membershipId, [(int) $orgAdminRole['id']], $userId);
            }

            $this->audit->record(
                $orgId,
                $userId,
                'user',
                'platform_owner,org_admin',
                'setup',
                'platform.first_run_completed',
                'success',
                $request,
                'organization',
                (string) $orgId
            );

            $this->sessions->flash('success', 'Organization created. Sign in with your administrator credentials.');
            return Response::redirect('/login');
        } catch (ValidationException $e) {
            return Response::html($this->view->render('auth/setup', [
                'pageTitle' => 'First-Run Organization Setup — ThreatSuite',
                'timezones' => \DateTimeZone::listIdentifiers(),
                'error' => $e->getMessage(),
                'errors' => $e->errors(),
                'old' => $old,
            ], 'layouts/auth'), 422);
        }
    }

    public function showForgotPassword(Request $request): Response
    {
        return Response::html($this->view->render('auth/forgot_password', [
            'pageTitle' => 'Password Recovery — ThreatSuite',
            'notice' => $this->sessions->flash('notice'),
        ], 'layouts/auth'));
    }

    public function handleForgotPassword(Request $request): Response
    {
        $email = (string) $request->post('email', '');
        $this->auth->requestPasswordReset($email, $request);
        // Never disclose whether the email exists (AUTH-05)
        $this->sessions->flash('notice', 'If an active account matches that email address, a single-use recovery token has been issued to your configured delivery handler.');
        return Response::redirect('/forgot-password');
    }

    public function showResetPassword(Request $request): Response
    {
        $token = (string) $request->query('token', '');
        return Response::html($this->view->render('auth/reset_password', [
            'pageTitle' => 'Reset Password — ThreatSuite',
            'token' => $token,
            'error' => null,
        ], 'layouts/auth'));
    }

    public function handleResetPassword(Request $request): Response
    {
        $token = (string) $request->post('token', '');
        $password = (string) $request->post('password', '');
        try {
            $this->auth->completePasswordReset($token, $password, $request);
            $this->sessions->flash('success', 'Password updated. You may now sign in.');
            return Response::redirect('/login');
        } catch (ValidationException $e) {
            return Response::html($this->view->render('auth/reset_password', [
                'pageTitle' => 'Reset Password — ThreatSuite',
                'token' => $token,
                'error' => $e->getMessage(),
            ], 'layouts/auth'), 422);
        }
    }

    public function showAcceptInvite(Request $request): Response
    {
        $token = (string) $request->query('token', '');
        return Response::html($this->view->render('auth/accept_invite', [
            'pageTitle' => 'Activate Account — ThreatSuite',
            'token' => $token,
            'error' => null,
        ], 'layouts/auth'));
    }

    public function handleAcceptInvite(Request $request): Response
    {
        $token = (string) $request->post('token', '');
        $fullName = (string) $request->post('full_name', '');
        $password = (string) $request->post('password', '');
        try {
            $this->auth->acceptInvite($token, $fullName, $password, $request);
            $this->sessions->flash('success', 'Account activated. Sign in to access your ThreatSuite workbench.');
            return Response::redirect('/login');
        } catch (ValidationException $e) {
            return Response::html($this->view->render('auth/accept_invite', [
                'pageTitle' => 'Activate Account — ThreatSuite',
                'token' => $token,
                'error' => $e->getMessage(),
            ], 'layouts/auth'), 422);
        }
    }

    public function showAccount(Request $request, AuthContext $ctx): Response
    {
        $activeSessions = $this->sessions->listActiveForUser($ctx->userId);
        $ownActivity = $ctx->organizationId !== null
            ? $this->audit->listRecentForUser($ctx->organizationId, $ctx->userId, 25)
            : [];

        return Response::html($this->view->render('auth/account', [
            'pageTitle' => 'Account & Security',
            'breadcrumbs' => [['label' => 'Account & Security', 'url' => '/account']],
            'activeSessions' => $activeSessions,
            'ownActivity' => $ownActivity,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function revokeSession(Request $request, AuthContext $ctx, array $params): Response
    {
        $sessionId = (int) ($params['id'] ?? 0);
        if ($this->sessions->revokeByIdForUser($sessionId, $ctx->userId, 'user_revoked')) {
            $this->audit->record(
                $ctx->organizationId,
                $ctx->userId,
                'user',
                $ctx->roleSnapshot(),
                'authentication',
                'auth.session_revoked',
                'success',
                $request,
                'user_session',
                (string) $sessionId,
                null,
                null,
                null,
                null,
                $ctx->sessionRef
            );
            $this->sessions->flash('success', 'Session revoked.');
        } else {
            $this->sessions->flash('error', 'Unable to revoke the selected session.');
        }
        return Response::redirect('/account');
    }
}
