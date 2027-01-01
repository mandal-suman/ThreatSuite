<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\IOCVault;

use ThreatSuite\Core\Database;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Providers\EnrichmentService;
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
        private readonly View $view,
        private readonly ?IocWatchlistService $watchlists = null,
        private readonly ?Database $db = null,
        private readonly ?EnrichmentService $enrichment = null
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
            if ($format === 'stix21') {
                $stixPreview = Stix21Converter::previewImport($rawPayload);
                if ($action === 'commit') {
                    $imported = 0;
                    $updated = 0;
                    foreach ($stixPreview['supported'] as $row) {
                        $res = $this->service->createOrUpdateManual($ctx, [
                            'indicator_type' => $row['indicator_type'],
                            'value' => $row['original_value'],
                            'threat_level' => 'medium',
                            'confidence' => 50,
                            'tlp' => $row['tlp'] ?? $defaultTlp,
                            'tags' => implode(',', $row['labels'] ?? []),
                            'source_provider' => 'stix21_import',
                            'source_reference' => $row['stix_id'] ?? '',
                            'analyst_notes' => 'Imported via STIX 2.1 bundle.',
                        ], $request);
                        if ($res['created']) {
                            $imported++;
                        } else {
                            $updated++;
                        }
                    }
                    $this->sessions->flash('success', sprintf('STIX 2.1 import committed: %d created, %d updated, %d unsupported, %d errors.', $imported, $updated, count($stixPreview['unsupported']), count($stixPreview['errors'])));
                    return Response::redirect('/iocs');
                }

                $validRows = array_map(static fn (array $r): array => [
                    'indicator_type' => $r['indicator_type'],
                    'normalized_value' => $r['normalized_value'],
                    'is_existing' => false,
                    'threat_level' => 'medium',
                    'tlp' => $r['tlp'],
                    'first_seen_at' => (string) ($r['first_seen'] ?? gmdate('Y-m-d H:i:s')),
                ], $stixPreview['supported']);
                $rejectedRows = [];
                foreach ($stixPreview['unsupported'] as $idx => $u) {
                    $rejectedRows[] = ['row_num' => $idx + 1, 'raw' => $u['type'] . ' (' . $u['id'] . ')', 'reason' => $u['reason']];
                }
                foreach ($stixPreview['errors'] as $idx => $err) {
                    $rejectedRows[] = ['row_num' => count($rejectedRows) + 1, 'raw' => 'error', 'reason' => $err];
                }
                $preview = [
                    'total_rows' => count($validRows) + count($rejectedRows),
                    'new_count' => count($validRows),
                    'existing_duplicates' => 0,
                    'valid_rows' => $validRows,
                    'rejected_rows' => $rejectedRows,
                ];
                return Response::html($this->view->render('iocs/import', [
                    'pageTitle' => 'STIX 2.1 Import Preview — IOCVault',
                    'breadcrumbs' => [['label' => 'IOCVault', 'url' => '/iocs'], ['label' => 'Bulk Import', 'url' => '/iocs/import']],
                    'preview' => $preview,
                    'format' => $format,
                    'defaultTlp' => $defaultTlp,
                    'rawPayload' => $rawPayload,
                    'error' => null,
                    'success' => null,
                ]));
            }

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
        if (!in_array($format, ['csv', 'json', 'stix21'], true)) {
            $format = 'csv';
        }
        $includeRed = ((string) $request->query('include_tlp_red', '0')) === '1';
        $filters = [
            'q' => trim((string) $request->query('q', '')),
            'indicator_type' => trim((string) $request->query('indicator_type', '')),
            'threat_level' => trim((string) $request->query('threat_level', '')),
            'disposition' => trim((string) $request->query('disposition', '')),
        ];

        $stamp = gmdate('Ymd-His');
        if ($format === 'stix21') {
            $this->rbac->requirePermission($ctx, 'iocs.export', $request, 'ioc_export');
            $rows = $this->repo->searchForOrg((int) $ctx->organizationId, $filters, 500, 0)['items'];
            if (!$includeRed) {
                $rows = array_values(array_filter($rows, static fn (array $r): bool => strtoupper((string) ($r['tlp'] ?? '')) !== 'TLP:RED'));
            }
            $bundle = Stix21Converter::exportBundle($rows);
            return Response::textDownload(
                json_encode($bundle, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                "threatsuite-iocs-{$stamp}.stix.json",
                'application/json; charset=UTF-8'
            );
        }

        $payload = $this->service->exportForOrg($ctx, $filters, $format, $includeRed, $request);
        return Response::textDownload(
            $payload,
            "threatsuite-iocs-{$stamp}.{$format}",
            $format === 'csv' ? 'text/csv; charset=UTF-8' : 'application/json; charset=UTF-8'
        );
    }

    public function cveIndex(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'iocs.read', $request, 'cve_lookup');
        return Response::html($this->view->render('iocs/cve', [
            'pageTitle' => 'CVE Context Lookup',
            'breadcrumbs' => [['label' => 'IOCVault', 'url' => '/iocs'], ['label' => 'CVE Context', 'url' => '/iocs/cve']],
            'cveId' => strtoupper(trim((string) $request->query('cve', ''))),
            'epss' => null,
            'nvd' => null,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function cveLookup(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'enrichment.run', $request, 'cve_lookup');
        $cveId = strtoupper(trim((string) $request->post('cve_id', '')));
        $confirmed = ((string) $request->post('confirm_external', '0')) === '1';
        $epssData = null;
        $nvdData = null;
        $error = null;

        if ($this->enrichment !== null) {
            try {
                $eRes = $this->enrichment->enrich($ctx, 'first_epss', 'cve', $cveId, $confirmed, null, $request);
                $epssData = ['status' => $eRes->status, 'result' => $eRes->providerResult ?? $eRes->error?->safeMessage, 'summary' => $eRes->responseSummary];
            } catch (ValidationException $e) {
                $error = $e->getMessage();
            }
            try {
                $nRes = $this->enrichment->enrich($ctx, 'nvd_cve', 'cve', $cveId, $confirmed, null, $request);
                $nvdData = ['status' => $nRes->status, 'result' => $nRes->providerResult ?? $nRes->error?->safeMessage, 'summary' => $nRes->responseSummary];
            } catch (ValidationException $e) {
                $error = $error ? ($error . ' | ' . $e->getMessage()) : $e->getMessage();
            }
        }

        return Response::html($this->view->render('iocs/cve', [
            'pageTitle' => 'CVE Context Lookup',
            'breadcrumbs' => [['label' => 'IOCVault', 'url' => '/iocs'], ['label' => 'CVE Context', 'url' => '/iocs/cve']],
            'cveId' => $cveId,
            'epss' => $epssData,
            'nvd' => $nvdData,
            'success' => null,
            'error' => $error,
        ]));
    }

    public function watchlists(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'iocs.read', $request, 'ioc_watchlist');
        $orgId = (int) $ctx->organizationId;
        $watchlistRows = $this->db !== null ? $this->db->fetchAll('SELECT * FROM ioc_watchlists WHERE organization_id = ? ORDER BY expires_at ASC LIMIT 100', [$orgId]) : [];
        $allowlistRows = $this->db !== null ? $this->db->fetchAll('SELECT * FROM ioc_allowlists WHERE organization_id = ? ORDER BY expires_at ASC LIMIT 100', [$orgId]) : [];

        return Response::html($this->view->render('iocs/watchlists', [
            'pageTitle' => 'IOC Watchlists & Allowlists',
            'breadcrumbs' => [['label' => 'IOCVault', 'url' => '/iocs'], ['label' => 'Watchlists & Allowlists', 'url' => '/iocs/watchlists']],
            'watchlists' => $watchlistRows,
            'allowlists' => $allowlistRows,
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    public function addWatchlist(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'iocs.create', $request, 'ioc_watchlist');
        if ($this->watchlists === null) {
            return Response::redirect('/iocs/watchlists');
        }
        try {
            $this->watchlists->add(
                (int) $ctx->organizationId,
                (string) $request->post('indicator_type', 'domain'),
                (string) $request->post('value', ''),
                (string) $request->post('label', ''),
                (string) $request->post('reason', ''),
                (string) $request->post('expires_at', gmdate('Y-m-d', time() + 30 * 86400)),
                $ctx->userId
            );
            $this->sessions->flash('success', 'Watchlist entry added (monitors local ThreatSuite sightings only).');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/iocs/watchlists');
    }

    public function addAllowlist(Request $request, AuthContext $ctx): Response
    {
        $this->rbac->requirePermission($ctx, 'iocs.update', $request, 'ioc_allowlist');
        if ($this->db === null) {
            return Response::redirect('/iocs/watchlists');
        }
        try {
            $norm = IocNormalizer::normalize((string) $request->post('indicator_type', 'domain'), (string) $request->post('value', ''));
            $reason = trim((string) $request->post('reason', ''));
            if (strlen($reason) < 5) {
                throw new ValidationException('Allowlist reason must be at least 5 characters.');
            }
            $expTs = strtotime((string) $request->post('expires_at', '') . ' UTC');
            if ($expTs === false || $expTs <= time()) {
                throw new ValidationException('Allowlist expiry must be a future UTC date.');
            }
            $this->db->execute(
                'INSERT INTO ioc_allowlists (allowlist_uid, organization_id, indicator_type, normalized_value, reason, created_by, expires_at, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                [AuditService::uuidV4(), (int) $ctx->organizationId, $norm['type'], $norm['normalized'], mb_substr($reason, 0, 500), $ctx->userId, gmdate('Y-m-d H:i:s', $expTs), gmdate('Y-m-d H:i:s')]
            );
            $this->sessions->flash('success', 'Expiring allowlist entry added.');
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }
        return Response::redirect('/iocs/watchlists');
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
            if (((int) $p['enabled']) !== 1 || (($p['lifecycle_state'] ?? 'active') !== 'active')) {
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
            'hasApprovedIpReputation' => $this->providers->hasApprovedIpReputationProvider($orgId),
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
