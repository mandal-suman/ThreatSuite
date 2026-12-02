<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers;

use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class ProviderController
{
    public function __construct(
        private readonly EnrichmentService $enrichment,
        private readonly ProviderRepository $repo,
        private readonly RbacService $rbac,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function adminIndex(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'organization.read', $request, 'external_provider');
        $orgId = (int) $ctx->organizationId;
        $providers = $this->repo->listForOrg($orgId);

        return Response::html($this->view->render('admin/providers', [
            'pageTitle' => 'External Intelligence Providers',
            'breadcrumbs' => [
                ['label' => 'Administration', 'url' => '/admin/organization'],
                ['label' => 'External Providers', 'url' => '/admin/providers'],
            ],
            'providers' => $providers,
            'registry' => ProviderRegistry::definitions(),
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    /** @param array<string, string> $params */
    public function configure(Request $request, AuthContext $ctx, array $params): Response
    {
        $key = (string) ($params['key'] ?? '');
        $enabled = ((string) $request->post('enabled', '0')) === '1';
        $apiKey = (string) $request->post('api_key', '');
        $ttl = (int) $request->post('cache_ttl_seconds', 3600);
        $quota = (int) $request->post('daily_quota_limit', 500);

        try {
            $this->enrichment->saveProviderConfiguration($ctx, $key, $enabled, $apiKey, $ttl, $quota, $request);
            $this->sessions->flash('success', "Provider '{$key}' settings saved.");
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/admin/providers');
    }

    /** @param array<string, string> $params */
    public function revoke(Request $request, AuthContext $ctx, array $params): Response
    {
        $key = (string) ($params['key'] ?? '');
        $this->enrichment->revokeCredential($ctx, $key, $request);
        $this->sessions->flash('success', "Credential revoked and provider '{$key}' disabled.");
        return Response::redirect('/admin/providers');
    }

    /** @param array<string, string> $params */
    public function test(Request $request, AuthContext $ctx, array $params): Response
    {
        $key = (string) ($params['key'] ?? '');
        try {
            $ok = $this->enrichment->testConnection($ctx, $key, $request);
            $this->sessions->flash($ok ? 'success' : 'error', $ok ? "Provider '{$key}' connectivity check succeeded." : "Provider '{$key}' connectivity check failed.");
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/admin/providers');
    }

    public function enrichIndicator(Request $request, AuthContext $ctx): Response
    {
        $providerKey = (string) $request->post('provider_key', '');
        $type = (string) $request->post('indicator_type', '');
        $value = (string) $request->post('indicator_value', '');
        $confirmed = ((string) $request->post('confirm_external', '0')) === '1';
        $caseIdRaw = (string) $request->post('case_id', '');
        $caseId = $caseIdRaw !== '' ? (int) $caseIdRaw : null;
        $redirectTo = (string) $request->post('redirect_to', '/iocs');
        if (!str_starts_with($redirectTo, '/')) {
            $redirectTo = '/iocs';
        }

        try {
            $res = $this->enrichment->enrich($ctx, $providerKey, $type, $value, $confirmed, $caseId, $request);
            if ($res->error !== null) {
                $this->sessions->flash('error', sprintf('%s [%s]: %s', $providerKey, $res->error->errorClass, $res->error->safeMessage));
            } else {
                $this->sessions->flash('success', sprintf('%s returned: %s', $providerKey, $res->providerResult ?? $res->status));
            }
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect($redirectTo);
    }
}
