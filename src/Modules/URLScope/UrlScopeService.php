<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\URLScope;

use ThreatSuite\Contracts\IocSightingDto;
use ThreatSuite\Contracts\RelationshipDto;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Correlations\CorrelationService;
use ThreatSuite\Modules\Findings\WorkbenchEmitter;
use ThreatSuite\Modules\IOCVault\IocVaultService;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

class UrlScopeService
{
    public function __construct(
        private readonly UrlScopeRepository $repo,
        private readonly UrlRedirectInspector $redirectInspector,
        private readonly CaseService $caseService,
        private readonly CaseRepository $caseRepo,
        private readonly IocVaultService $iocVault,
        private readonly CorrelationService $correlations,
        private readonly RbacService $rbac,
        private readonly AuditService $audit,
        private readonly ?WorkbenchEmitter $emitter = null
    ) {
    }

    public function analyze(AuthContext $ctx, int $caseId, string $rawUrl, bool $inspectRedirects, Request $request): string
    {
        $case = $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'analysis.run', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;

        $lexical = UrlLexicalAnalyzer::analyze($rawUrl);
        $redirectHops = [];
        $tls = null;
        $ssrfBlocked = false;

        if ($inspectRedirects) {
            $redir = $this->redirectInspector->inspect($lexical['normalized_url']);
            $redirectHops = $redir['hops'];
            $tls = $redir['tls'];
            $ssrfBlocked = $redir['ssrf_blocked'];
        }

        $analysisUid = AuditService::uuidV4();
        $now = gmdate('Y-m-d H:i:s');
        $this->repo->saveAnalysis([
            'analysis_uid' => $analysisUid,
            'organization_id' => $orgId,
            'case_id' => $caseId,
            'original_url' => $lexical['original_url'],
            'redacted_url' => $lexical['redacted_url'],
            'normalized_url' => $lexical['normalized_url'],
            'scheme' => $lexical['scheme'],
            'host' => $lexical['host'],
            'punycode_host' => $lexical['punycode_host'],
            'port' => $lexical['port'],
            'path' => $lexical['path'],
            'parsed_parts' => $lexical['parsed_parts'],
            'signals' => $lexical['signals'],
            'redirect_hops' => $redirectHops,
            'tls' => $tls,
            'redirect_inspected' => $inspectRedirects,
            'ssrf_blocked' => $ssrfBlocked,
            'analyzed_by' => $ctx->userId,
            'analyzed_at' => $now,
        ]);

        // Correlate locally without sending URL externally
        $corrInputs = [
            ['type' => 'url', 'value' => $lexical['normalized_url'], 'context' => 'URLScope input URL'],
        ];
        if (filter_var(trim($lexical['host'], '[]'), FILTER_VALIDATE_IP) === false) {
            $corrInputs[] = ['type' => 'domain', 'value' => $lexical['host'], 'context' => 'URLScope host'];
        }
        $this->correlations->correlateCaseIndicators($ctx, $caseId, null, 'urlscope', $corrInputs, $request);

        if ($this->emitter !== null) {
            $run = $this->emitter->startRun($orgId, $caseId, null, 'urlscope', '2.0.0', null, $ctx->userId, 'user', $request->requestId());
            foreach ((array) ($lexical['signals'] ?? []) as $sig) {
                if (!is_array($sig)) {
                    continue;
                }
                $sev = strtolower((string) ($sig['severity'] ?? 'low'));
                $this->emitter->emitSimpleFinding(
                    $orgId, $caseId, null, $run['id'],
                    'urlscope', 'heuristic',
                    (string) ($sig['code'] ?? 'URL-SIGNAL'),
                    (string) ($sig['title'] ?? $sig['label'] ?? 'URL lexical signal'),
                    (string) ($sig['detail'] ?? $sig['explanation'] ?? 'Heuristic URL structure observation.'),
                    in_array($sev, ['informational', 'low', 'medium', 'high', 'critical'], true) ? $sev : 'low',
                    null, null, null,
                    $lexical['redacted_url'], $lexical['redacted_url'],
                    null, null,
                    'Lexical/heuristic signal only; does not confirm malicious destination.',
                    $sig
                );
            }
            $this->emitter->link(new RelationshipDto(
                $orgId, $caseId, 'case', (string) $case['case_key'], 'url', $lexical['redacted_url'],
                RelationshipDto::TYPE_OBSERVED_IN, 'urlscope', 'Analyzed in URLScope (query-redacted for graph safety).'
            ));
            $prevUrl = $lexical['redacted_url'];
            foreach ($redirectHops as $hop) {
                if (is_array($hop) && !empty($hop['location'])) {
                    $nextHost = (string) (parse_url((string) $hop['location'], PHP_URL_HOST) ?: $hop['location']);
                    $this->emitter->link(new RelationshipDto(
                        $orgId, $caseId, 'url', $prevUrl, 'domain', strtolower($nextHost),
                        RelationshipDto::TYPE_REDIRECTS_TO, 'urlscope', 'HTTP redirect hop observed via SSRF-hardened fetcher.'
                    ));
                    $prevUrl = strtolower($nextHost);
                }
            }
            $this->emitter->finishRun($run['id'], $ssrfBlocked ? 'partial' : 'succeeded', 1, 1, $ssrfBlocked ? 1 : 0);
        }

        $this->caseRepo->recordEvent($caseId, $orgId, $ctx->userId, 'urlscope.analyzed', "URLScope analyzed host {$lexical['host']}", [
            'analysis_uid' => $analysisUid,
            'redacted_url' => $lexical['redacted_url'],
            'redirect_inspected' => $inspectRedirects,
            'ssrf_blocked' => $ssrfBlocked,
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'urlscope',
            'urlscope.analyze',
            'success',
            $request,
            'urlscope_analysis',
            $analysisUid,
            $caseId,
            null,
            [
                'host' => $lexical['host'],
                'redacted_url' => $lexical['redacted_url'],
                'redirect_inspected' => $inspectRedirects,
                'ssrf_blocked' => $ssrfBlocked,
            ],
            null,
            $ctx->sessionRef
        );

        return $analysisUid;
    }

    public function promoteToIocVault(AuthContext $ctx, string $analysisUid, Request $request): int
    {
        $this->rbac->requirePermission($ctx, 'iocs.create', $request, 'urlscope_analysis', $analysisUid);
        $orgId = (int) $ctx->organizationId;
        $row = $this->repo->findByUidForOrg($analysisUid, $orgId);
        if ($row === null) {
            throw new NotFoundException('URLScope analysis not found.');
        }

        $caseId = (int) $row['case_id'];
        $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        $now = gmdate('Y-m-d H:i:s');

        $dtos = [
            new IocSightingDto($orgId, $caseId, null, 'urlscope', 'url', (string) $row['original_url'], (string) $row['normalized_url'], 'URLScope target URL', $now),
        ];
        if (filter_var(trim((string) $row['host'], '[]'), FILTER_VALIDATE_IP) === false) {
            $dtos[] = new IocSightingDto($orgId, $caseId, null, 'urlscope', 'domain', (string) $row['host'], (string) $row['host'], 'URLScope host', $now);
        }

        return $this->iocVault->recordSightings($dtos, $ctx->userId);
    }
}
