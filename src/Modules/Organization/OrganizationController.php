<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Organization;

use ThreatSuite\Core\Config;
use ThreatSuite\Core\Exceptions\AuthorizationException;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Auth\UserRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacRepository;
use ThreatSuite\Modules\Rbac\RbacService;

final class OrganizationController
{
    public function __construct(
        private readonly OrganizationService $orgService,
        private readonly OrganizationRepository $orgRepo,
        private readonly UserRepository $users,
        private readonly RbacRepository $rbacRepo,
        private readonly RbacService $rbac,
        private readonly SessionManager $sessions,
        private readonly AuditService $audit,
        private readonly Config $config,
        private readonly View $view
    ) {
    }

    public function showProfile(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'organization.read', $request, 'organization');
        $orgId = (int) $ctx->organizationId;
        $org = $this->orgRepo->findById($orgId);
        $settings = $this->orgService->getEffectiveSettings($orgId);
        $history = $this->orgRepo->getSettingsHistory($orgId, 40);

        $allOrgs = $ctx->hasPermission('organization.manage_all') ? $this->orgRepo->listAll() : [];

        return Response::html($this->view->render('admin/organization', [
            'pageTitle' => 'Organization Profile & Governance',
            'breadcrumbs' => [
                ['label' => 'Administration', 'url' => '/admin/organization'],
                ['label' => 'Organization Profile', 'url' => '/admin/organization'],
            ],
            'org' => $org,
            'settings' => $settings,
            'history' => $history,
            'allOrgs' => $allOrgs,
            'timezones' => \DateTimeZone::listIdentifiers(),
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function updateProfile(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'organization.update', $request, 'organization');
        $orgId = (int) $ctx->organizationId;
        try {
            $this->orgService->updateProfile($ctx, $orgId, [
                'name' => $request->post('name', ''),
                'contact_email' => $request->post('contact_email', ''),
                'website' => $request->post('website', ''),
                'timezone' => $request->post('timezone', 'UTC'),
                'locale' => $request->post('locale', 'en_US'),
            ], $request);
            $this->sessions->flash('success', 'Organization profile updated.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/admin/organization');
    }

    public function updateSettings(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'settings.manage', $request, 'organization_settings');
        $orgId = (int) $ctx->organizationId;
        try {
            $this->orgService->updateSettings($ctx, $orgId, [
                'evidence_retention_days' => $request->post('evidence_retention_days', 365),
                'audit_retention_days' => $request->post('audit_retention_days', 730),
                'max_upload_mb' => $request->post('max_upload_mb', 10),
                'allowed_file_types' => $request->post('allowed_file_types', 'eml,log,txt,csv,json'),
                'session_idle_minutes' => $request->post('session_idle_minutes', 30),
            ], $request);
            $this->sessions->flash('success', 'Retention and security settings updated.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/admin/organization');
    }

    public function uploadLogo(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'organization.update', $request, 'organization');
        $file = $request->file('logo');
        if ($file === null) {
            $this->sessions->flash('error', 'Select a PNG, JPEG, or WebP logo file.');
            return Response::redirect('/admin/organization');
        }
        try {
            $this->orgService->uploadLogo($ctx, (int) $ctx->organizationId, $file, $request);
            $this->sessions->flash('success', 'Organization logo updated.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/admin/organization');
    }

    public function serveLogo(Request $request, AuthContext $ctx): Response
    {
        if ($ctx->organizationId === null) {
            throw new NotFoundException();
        }
        $org = $this->orgRepo->findById($ctx->organizationId);
        if ($org === null || empty($org['logo_storage_key'])) {
            throw new NotFoundException('Organization logo not configured.');
        }
        $dir = realpath($this->config->resolvePath((string) $this->config->get('app.storage.org_logos', 'storage/org_logos')));
        $cleanKey = basename((string) $org['logo_storage_key']);
        $path = $dir !== false ? $dir . '/' . $cleanKey : '';
        if (!is_file($path)) {
            throw new NotFoundException();
        }
        $content = file_get_contents($path) ?: '';
        return (new Response($content, 200))
            ->withHeader('Content-Type', (string) ($org['logo_mime_type'] ?? 'image/png'))
            ->withHeader('Cache-Control', 'private, max-age=3600');
    }

    public function switchOrganization(Request $request, AuthContext $ctx): Response
    {
        $targetOrgId = (int) $request->post('organization_id', 0);
        $membership = $this->rbacRepo->findActiveMembership($ctx->userId, $targetOrgId);
        if ($membership === null || $membership['org_status'] !== 'active') {
            $this->audit->record(
                $ctx->organizationId,
                $ctx->userId,
                'user',
                $ctx->roleSnapshot(),
                'security',
                'organization.switch_denied',
                'denied',
                $request,
                'organization',
                (string) $targetOrgId,
                null,
                null,
                null,
                'NOT_ORG_MEMBER',
                $ctx->sessionRef
            );
            throw new AuthorizationException('You do not belong to the requested active organization.');
        }

        $oldOrgId = $ctx->organizationId;
        $newRef = $this->sessions->switchOrganization($targetOrgId);

        $this->audit->record(
            $targetOrgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'organization',
            'organization.switch',
            'success',
            $request,
            'organization',
            (string) $targetOrgId,
            null,
            null,
            ['from_organization_id' => $oldOrgId, 'to_organization_id' => $targetOrgId],
            null,
            $newRef
        );

        $this->sessions->flash('success', 'Switched active organization context to ' . $membership['org_name'] . '.');
        return Response::redirect('/dashboard');
    }

    public function createOrganizationPlatform(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'organization.manage_all', $request, 'organization');
        try {
            $newOrgId = $this->orgService->createOrganization([
                'name' => $request->post('name', ''),
                'slug' => $request->post('slug', ''),
                'contact_email' => $request->post('contact_email', ''),
                'website' => $request->post('website', ''),
                'timezone' => $request->post('timezone', 'UTC'),
                'locale' => 'en_US',
            ], $ctx->userId, $request);

            // Grant current platform owner org_admin membership on new org so it meets ORG-04
            $membershipId = $this->users->createMembership($newOrgId, $ctx->userId, 'active');
            $orgAdminRole = $this->rbacRepo->findRoleByKeyForOrg('org_admin', $newOrgId);
            if ($orgAdminRole !== null) {
                $this->rbacRepo->setMembershipRoles($membershipId, [(int) $orgAdminRole['id']], $ctx->userId);
            }
            $this->sessions->flash('success', 'New organization created.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/admin/organization');
    }

    /** @param array<string, string> $params */
    public function updateStatusPlatform(Request $request, AuthContext $ctx, array $params): Response
    {
        $this->rbac->requirePermission($ctx, 'organization.manage_all', $request, 'organization');
        $targetOrgId = (int) ($params['id'] ?? 0);
        $status = (string) $request->post('status', '');
        try {
            $this->orgService->changeStatus($ctx, $targetOrgId, $status, $request);
            $this->sessions->flash('success', "Organization status updated to {$status}.");
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/admin/organization');
    }
}
