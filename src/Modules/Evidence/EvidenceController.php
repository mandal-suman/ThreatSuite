<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Evidence;

use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Core\Response;
use ThreatSuite\Core\SessionManager;
use ThreatSuite\Core\View;
use ThreatSuite\Modules\Rbac\AuthContext;

final class EvidenceController
{
    public function __construct(
        private readonly EvidenceVaultService $vault,
        private readonly SessionManager $sessions,
        private readonly View $view
    ) {
    }

    /** @param array<string, string> $params */
    public function upload(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        $file = $request->file('artifact');
        if ($file === null) {
            $this->sessions->flash('error', 'Select a file to quarantine into the Evidence Vault.');
            return Response::redirect('/cases/' . $caseId . '?tab=evidence');
        }

        try {
            $res = $this->vault->ingestUploadedFile($ctx, $caseId, $file, 'evidence_vault', $request);
            $msg = 'Evidence quarantined and hashed (SHA-256: ' . substr($res['sha256'], 0, 12) . '…).';
            if ($res['is_duplicate']) {
                $msg .= ' Note: identical SHA-256 content already exists in this organization.';
            }
            $this->sessions->flash('success', $msg);
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
        }

        return Response::redirect('/cases/' . $caseId . '?tab=evidence');
    }

    /** @param array<string, string> $params */
    public function preview(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $data = $this->vault->getSafePreview($ctx, $uid, $request);
        $artifact = $data['artifact'];

        return Response::html($this->view->render('cases/artifact_preview', [
            'pageTitle' => 'Evidence Inspection — ' . $artifact['original_filename'],
            'breadcrumbs' => [
                ['label' => 'Cases & Evidence', 'url' => '/cases'],
                ['label' => (string) $artifact['case_key'], 'url' => '/cases/' . (int) $artifact['case_id'] . '?tab=evidence'],
                ['label' => (string) $artifact['original_filename'], 'url' => '/evidence/' . $uid],
            ],
            'artifact' => $artifact,
            'previewText' => $data['preview_text'],
            'truncated' => $data['truncated'],
            'custodyEvents' => $data['custody_events'],
            'success' => $this->sessions->flash('success'),
            'error' => $this->sessions->flash('error'),
        ]));
    }

    /** @param array<string, string> $params */
    public function verify(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $result = $this->vault->verifyIntegrity($ctx, $uid, $request);
        if ($request->isAjax()) {
            return Response::json($result, $result['verified'] ? 200 : 409);
        }

        if ($result['verified']) {
            $this->sessions->flash('success', 'SHA-256 integrity verified: stored bytes match intake digest.');
        } else {
            $this->sessions->flash('error', 'INTEGRITY MISMATCH: stored artifact bytes do not match intake SHA-256!');
        }
        return Response::redirect('/evidence/' . rawurlencode($uid));
    }

    /** @param array<string, string> $params */
    public function download(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        try {
            $prepared = $this->vault->prepareAuthorizedDownload($ctx, $uid, $request);
            $artifact = $prepared['artifact'];
            return Response::download(
                $prepared['file_path'],
                (string) $artifact['original_filename'],
                'application/octet-stream'
            );
        } catch (ValidationException $e) {
            $this->sessions->flash('error', $e->getMessage());
            return Response::redirect('/evidence/' . rawurlencode($uid));
        }
    }

    /** @param array<string, string> $params */
    public function toggleHold(Request $request, AuthContext $ctx, array $params): Response
    {
        $uid = (string) ($params['uid'] ?? '');
        $hold = ((string) $request->post('hold', '1')) === '1';
        $this->vault->toggleLegalHold($ctx, $uid, $hold, $request);
        $this->sessions->flash('success', $hold ? 'Legal hold placed on artifact.' : 'Legal hold released from artifact.');
        return Response::redirect('/evidence/' . rawurlencode($uid));
    }

    /** @param array<string, string> $params */
    public function manifest(Request $request, AuthContext $ctx, array $params): Response
    {
        $caseId = (int) ($params['id'] ?? 0);
        $manifest = $this->vault->buildCaseManifest($ctx, $caseId, $request);
        $json = json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $safeCaseKey = preg_replace('/[^A-Za-z0-9_-]/', '_', (string) $manifest['case_key']);
        return Response::textDownload($json, "evidence-manifest-{$safeCaseKey}.json", 'application/json; charset=UTF-8');
    }
}
