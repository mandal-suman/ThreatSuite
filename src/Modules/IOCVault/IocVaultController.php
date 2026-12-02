<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\IOCVault;

use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Providers\ProviderRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

final class IocVaultController
{
    public function __construct(
        private readonly IocVaultService $service,
        private readonly IocRepository $repo,
        private readonly CaseRepository $caseRepo,
        private readonly ProviderRepository $providers,
        private readonly RbacService $rbac,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    public function index(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'iocs.read', $request, 'ioc');
        $orgId = (int) $ctx->organizationId;

        $page = max(1, (int) $request->query('page', 1));
        $limit = 25;
        $offset = ($page - 1) * $limit;

        $filters = [
            'q' => trim((string) $request->query('q', '')),
            'indicator_type' => trim((string) $request->query('indicator_type', '')),
            'threat_level' => trim((string) $request->query('threat_level', '')),
            'tlp' => trim((string) $request->query('tlp', '')),
            'disposition' => trim((string) $request->query('disposition', '')),
            'confidence_min' => trim((string) $request->query('confidence_min', '')),
        ];

        $result = $this->repo->searchForOrg($orgId, $filters, $limit, $offset);
        $cases = $this->caseRepo->searchForOrg($orgId, $ctx, [], 50, 0)['items'];

        return Response::html($this->view->render('iocs/index', [
            'pageTitle' => 'IOCVault — Threat Intelligence',
            'breadcrumbs' => [['label' => 'IOCVault', 'url' => '/iocs']],
            'iocs' => $result['items'],
            'total' => $result['total'],
            'page' => $page,
            'limit' => $limit,
            'filters' => $filters,
            'cases' => $cases,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function store(Request $request, AuthContext $ctx): Response
    {
        try {
            $res = $this->service->createOrUpdateManual($ctx, [
                'indicator_type' => $request->post('indicator_type', ''),
                'value' => $request->post('value', ''),
                'threat_level' => $request->post('threat_level', 'medium'),
                'confidence' => $request->post('confidence', 50),
                'tlp' => $request->post('tlp', 'TLP:AMBER'),
                'tags' => $request->post('tags', ''),
                'source_provider' => $request->post('source_provider', 'local_analyst'),
                'source_reference' => $request->post('source_reference', ''),
                'analyst_notes' => $request->post('analyst_notes', ''),
                'case_id' => $request->post('case_id', ''),
            ], $request);
            $this->sessions->flash('success', $res['created'] ? 'Indicator added to IOCVault.' : 'Existing canonical indicator updated.');
            return Response::redirect('/iocs/' . $res['ioc_uid']);
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
            return Response::redirect('/iocs');
        }
    }

    public function showImport(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'iocs.create', $request, 'ioc_import');
        return Response::html($this->view->render('iocs/import', [
            'pageTitle' => 'Bulk Import — IOCVault',
            'breadcrumbs' => [
                ['label' => 'IOCVault', 'url' => '/iocs'],
                ['label' => 'Bulk Import', 'url' => '/iocs/import'],
            ],
            'preview' => null,
            'format' => 'csv',
            'defaultTlp' => 'TLP:AMBER',
            'rawPayload' => '',
            'error' => $this->sessions->flash('error'),
            'success' => $this->sessions->flash('success'),
        ]));
    }

    public function handleImport(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'iocs.create', $request, 'ioc_import');
        $orgId = (int) $ctx->organizationId;
        $action = (string) $request->post('action', 'preview');
        $format = strtolower((string) $request->post('format', 'csv'));
        $defaultTlp = strtoupper((string) $request->post('default_tlp', 'TLP:AMBER'));
        $rawPayload = (string) $request->post('raw_payload', '');

        $uploaded = $request->file('import_file');
        if ($uploaded !== null && ($uploaded['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK && is_string($uploaded['tmp_name'] ?? null)) {
            if ((int) ($uploaded['size'] ?? 0) <= 2097152) {
                $rawPayload = file_get_contents((string) $uploaded['tmp_name']) ?: $rawPayload;
            } else {
                $this->sessions->flash('error', 'Import file must be 2 MB or smaller.');
                return Response::redirect('/iocs/import');
            }
        }

        try {
            if ($action === 'commit') {
                $res = $this->service->commitImport($ctx, $format, $rawPayload, $defaultTlp, $request);
                $this->sessions->flash(
                    'success',
                    sprintf('Import committed (Batch %s): %d created, %d updated, %d rejected.', substr($res['batch_uid'], 0, 8), $res['imported'], $res['updated'], $res['rejected'])
                );
                return Response::redirect('/iocs');
            }

            $preview = $this->service->previewImport($orgId, $format, $rawPayload, $defaultTlp);
            return Response::html($this->view->render('iocs/import', [
                'pageTitle' => 'Bulk Import Preview — IOCVault',
                'breadcrumbs' => [
                    ['label' => 'IOCVault', 'url' => '/iocs'],
                    ['label' => 'Bulk Import', 'url' => '/iocs/import'],
                ],
                'preview' => $preview,
                'format' => $format,
                'defaultTlp' => $defaultTlp,
                'rawPayload' => $rawPayload,
                'error' => null,
                'success' => null,
            ]));
        } catch (ValidationException $e) {
            return Response::html($this->view->render('iocs/import', [
                'pageTitle' => 'Bulk Import — IOCVault',
                'breadcrumbs' => [
                    ['label' => 'IOCVault', 'url' => '/iocs'],
                    ['label' => 'Bulk Import', 'url' => '/iocs/import'],
                ],
                'preview' => null,
                'format' => $format,
                'defaultTlp' => $defaultTlp,
                'rawPayload' => $rawPayload,
                'error' => $e->getMessage(),
                'success' => null,
            ]), 422);
        }
    }

    public function export(Request $request, AuthContext $ctx): Response
    {
        $format = strtolower((string) $request->query('format', 'csv'));
        if (!in_array($format, ['csv', 'json'], true)) {
            $format = 'csv';
        }
        $includeRed = ((string) $request->query('include_tlp_red', '0')) === '1';
        $filters = [
            'q' => trim((string) $request->query('q', '')),
            'indicator_type' => trim((string) $request->query('indicator_type', '')),
            'threat_level' => trim((string) $request->query('threat_level', '')),
            'disposition' => trim((string) $request->query('disposition', '')),
        ];

        $payload = $this->service->exportForOrg($ctx, $filters, $format, $includeRed, $request);
        $stamp = gmdate('Ymd-His');
        return Response::textDownload(
            $payload,
            "threatsuite-iocs-{$stamp}.{$format}",
            $format === 'csv' ? 'text/csv; charset=UTF-8' : 'application/json; charset=UTF-8'
        );
    }

    /** @param array<string, string> $params */
    public function show(Request $request, AuthContext $ctx, array $params): Response
    {
        $this->rbac->requirePermission($ctx, 'iocs.read', $request, 'ioc');
        $orgId = (int) $ctx->organizationId;
        $uid = (string) ($params['uid'] ?? '');
        $ioc = $this->repo->findByUidForOrg($uid, $orgId);
        if ($ioc === null) {
            throw new NotFoundException('IOC record not found.');
        }

        $sightings = $this->repo->listSightingsForIoc((int) $ioc['id'], $orgId);
        $enrichments = $this->providers->listForIndicator($orgId, (string) $ioc['indicator_type'], (string) $ioc['normalized_value'], 20);
        $allProviders = $this->providers->listForOrg($orgId);
        $matchingProviders = array_values(array_filter($allProviders, static function (array $p) use ($ioc): bool {
            if (((int) $p['enabled']) !== 1) {
                return false;
            }
            $def = \ThreatSuite\Modules\Providers\ProviderRegistry::definitions()[$p['provider_key']] ?? null;
            return $def !== null && in_array((string) $ioc['indicator_type'], $def['supported_types'], true) && in_array('lookup', $def['capabilities'], true);
        }));

        return Response::html($this->view->render('iocs/show', [
            'pageTitle' => 'IOC — ' . $ioc['normalized_value'],
            'breadcrumbs' => [
                ['label' => 'IOCVault', 'url' => '/iocs'],
                ['label' => (string) $ioc['normalized_value'], 'url' => '/iocs/' . $uid],
            ],
            'ioc' => $ioc,
            'sightings' => $sightings,
            'enrichments' => $enrichments,
            'matchingProviders' => $matchingProviders,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    /** @param array<string, string> $params */
    public function assess(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        try {
            $this->service->updateAssessment($ctx, $uid, [
                'threat_level' => $request->post('threat_level', ''),
                'confidence' => $request->post('confidence', 50),
                'tlp' => $request->post('tlp', ''),
                'disposition' => $request->post('disposition', ''),
                'disposition_reason' => $request->post('disposition_reason', ''),
                'analyst_notes' => $request->post('analyst_notes', ''),
            ], $request);
            $this->sessions->flash('success', 'IOC assessment and disposition updated.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/iocs/' . rawurlencode($uid));
    }
}
