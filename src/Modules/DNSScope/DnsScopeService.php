<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\DNSScope;

use ThreatSuite\Contracts\IocSightingDto;
use ThreatSuite\Contracts\RelationshipDto;
use ThreatSuite\Core\Exceptions\NotFoundException;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Core\Request;
use ThreatSuite\Modules\Audit\AuditService;
use ThreatSuite\Modules\Cases\CaseRepository;
use ThreatSuite\Modules\Cases\CaseService;
use ThreatSuite\Modules\Correlations\CorrelationService;
use ThreatSuite\Modules\Findings\WorkbenchEmitter;
use ThreatSuite\Modules\IOCVault\IocNormalizer;
use ThreatSuite\Modules\IOCVault\IocVaultService;
use ThreatSuite\Modules\Providers\ProviderRepository;
use ThreatSuite\Modules\Rbac\AuthContext;
use ThreatSuite\Modules\Rbac\RbacService;

class DnsScopeService
{
    public function __construct(
        private readonly DnsResolverService $resolver,
        private readonly DnsScopeRepository $repo,
        private readonly ProviderRepository $providers,
        private readonly CaseService $caseService,
        private readonly CaseRepository $caseRepo,
        private readonly IocVaultService $iocVault,
        private readonly CorrelationService $correlations,
        private readonly RbacService $rbac,
        private readonly AuditService $audit,
        private readonly ?WorkbenchEmitter $emitter = null
    ) {
    }

    public function query(
        AuthContext $ctx,
        int $caseId,
        string $rawTarget,
        string $resolverKey,
        ?string $dkimSelector,
        Request $request
    ): string {
        $case = $this->caseService->getAuthorizedCase($ctx, $caseId, $request);
        $this->rbac->requirePermission($ctx, 'analysis.run', $request, 'case', (string) $case['case_key'], $caseId);
        $orgId = (int) $ctx->organizationId;

        if ($resolverKey !== 'system') {
            $prov = $this->providers->findForOrg($orgId, $resolverKey);
            if ($prov !== null && ((int) $prov['enabled']) !== 1) {
                throw new ValidationException("External resolver '{$resolverKey}' is disabled by organization policy. Use System Resolver or enable it under External Providers.");
            }
        }

        $target = trim($rawTarget);
        $isIp = filter_var($target, FILTER_VALIDATE_IP) !== false;
        $queryKind = $isIp ? 'ptr_ip' : 'domain';

        if ($isIp) {
            $ptrName = DnsResolverService::ipToPtrName($target);
            if ($ptrName === null) {
                throw new ValidationException('Invalid IP address for PTR lookup.');
            }
            $res = $this->resolver->resolve($ptrName, ['PTR'], $resolverKey);
            $spfAnalysis = DnsPolicyParser::parseSpf(null);
            $dmarcAnalysis = DnsPolicyParser::parseDmarc(null);
            $dkimAnalysis = null;
            $heuristics = [];
        } else {
            $norm = IocNormalizer::normalize('domain', $target);
            $domain = $norm['normalized'];
            $res = $this->resolver->resolve($domain, DnsResolverService::RECORD_TYPES, $resolverKey);

            // Extract SPF TXT record
            $spfTxt = null;
            foreach ($res['records'] as $rec) {
                if ($rec['type'] === 'TXT' && str_starts_with(strtolower((string) $rec['value']), 'v=spf1')) {
                    $spfTxt = (string) $rec['value'];
                    break;
                }
            }
            $spfAnalysis = DnsPolicyParser::parseSpf($spfTxt);

            // Query _dmarc.<domain>
            $dmarcRes = $this->resolver->resolve('_dmarc.' . $domain, ['TXT'], $resolverKey);
            $dmarcTxt = null;
            foreach ($dmarcRes['records'] as $rec) {
                if ($rec['type'] === 'TXT' && str_starts_with(strtoupper((string) $rec['value']), 'V=DMARC1')) {
                    $dmarcTxt = (string) $rec['value'];
                    break;
                }
            }
            $dmarcAnalysis = DnsPolicyParser::parseDmarc($dmarcTxt);

            $dkimAnalysis = null;
            $sel = trim((string) $dkimSelector);
            if ($sel !== '' && preg_match('/^[A-Za-z0-9._-]{1,64}$/', $sel) === 1) {
                $dkimRes = $this->resolver->resolve($sel . '._domainkey.' . $domain, ['TXT'], $resolverKey);
                $dkimTxt = $dkimRes['records'][0]['value'] ?? null;
                $dkimAnalysis = DnsPolicyParser::parseDkimTxt(is_string($dkimTxt) ? $dkimTxt : null, $sel);
            }

            $heuristics = DnsPolicyParser::buildHeuristics($domain, $res['records']);
            $target = $domain;
        }

        $analysisUid = AuditService::uuidV4();
        $this->repo->saveAnalysis([
            'analysis_uid' => $analysisUid,
            'organization_id' => $orgId,
            'case_id' => $caseId,
            'query_target' => $target,
            'query_kind' => $queryKind,
            'resolver_key' => $resolverKey,
            'response_status' => $res['status'],
            'dnssec_ad' => $res['dnssec_ad'],
            'records' => $res['records'],
            'spf_analysis' => $spfAnalysis,
            'dmarc_analysis' => $dmarcAnalysis,
            'dkim_analysis' => $dkimAnalysis,
            'heuristics' => $heuristics,
            'analyzed_by' => $ctx->userId,
            'analyzed_at' => gmdate('Y-m-d H:i:s'),
        ]);

        // Correlate target & resolved IPs against local IOCVault & prior case sightings
        $corrInputs = [];
        if ($isIp) {
            $corrInputs[] = ['type' => str_contains($target, ':') ? 'ipv6' : 'ipv4', 'value' => $target, 'context' => 'DNSScope PTR target'];
        } else {
            $corrInputs[] = ['type' => 'domain', 'value' => $target, 'context' => 'DNSScope target domain'];
        }
        foreach ($res['records'] as $rec) {
            if ($rec['type'] === 'A') {
                $corrInputs[] = ['type' => 'ipv4', 'value' => (string) $rec['value'], 'context' => 'DNSScope A record'];
            } elseif ($rec['type'] === 'AAAA') {
                $corrInputs[] = ['type' => 'ipv6', 'value' => (string) $rec['value'], 'context' => 'DNSScope AAAA record'];
            }
        }
        $this->correlations->correlateCaseIndicators($ctx, $caseId, null, 'dnsscope', $corrInputs, $request);

        if ($this->emitter !== null) {
            $run = $this->emitter->startRun($orgId, $caseId, null, 'dnsscope', '2.0.0', null, $ctx->userId, 'user', $request->requestId());
            foreach ($heuristics as $h) {
                if (!is_array($h)) {
                    continue;
                }
                $this->emitter->emitSimpleFinding(
                    $orgId, $caseId, null, $run['id'],
                    'dnsscope', 'heuristic',
                    (string) ($h['code'] ?? 'DNS-HEURISTIC'),
                    (string) ($h['title'] ?? 'DNS heuristic observation'),
                    (string) ($h['detail'] ?? $h['explanation'] ?? 'Resolver- and time-dependent DNS heuristic.'),
                    'low', null, null, null,
                    $target, $target, null, null,
                    'DNS answers are time- and resolver-dependent; low TTL or entropy alone does not prove maliciousness.',
                    $h
                );
            }
            if (!$isIp) {
                foreach ($res['records'] as $rec) {
                    if (in_array($rec['type'], ['A', 'AAAA'], true) && !empty($rec['value'])) {
                        $ipType = $rec['type'] === 'AAAA' ? 'ipv6' : 'ipv4';
                        $this->emitter->link(new RelationshipDto(
                            $orgId, $caseId, 'domain', $target, $ipType, (string) $rec['value'],
                            RelationshipDto::TYPE_RESOLVES_TO, 'dnsscope',
                            "Resolved via {$resolverKey} ({$rec['type']} record)."
                        ));
                    }
                }
            }
            $this->emitter->finishRun($run['id'], 'succeeded', count($res['records']), count($res['records']), 0);
        }

        $this->caseRepo->recordEvent($caseId, $orgId, $ctx->userId, 'dnsscope.queried', "DNSScope queried {$target} via {$resolverKey} ({$res['status']})", [
            'analysis_uid' => $analysisUid,
            'record_count' => count($res['records']),
        ]);

        $this->audit->record(
            $orgId,
            $ctx->userId,
            'user',
            $ctx->roleSnapshot(),
            'dnsscope',
            'dnsscope.query',
            'success',
            $request,
            'dnsscope_analysis',
            $analysisUid,
            $caseId,
            null,
            ['target' => $target, 'resolver' => $resolverKey, 'status' => $res['status'], 'records' => count($res['records'])],
            null,
            $ctx->sessionRef
        );

        return $analysisUid;
    }

    public function promoteToIocVault(AuthContext $ctx, string $analysisUid, Request $request): int
    {
        $this->rbac->requirePermission($ctx, 'iocs.create', $request, 'dnsscope_analysis', $analysisUid);
        $orgId = (int) $ctx->organizationId;
        $row = $this->repo->findByUidForOrg($analysisUid, $orgId);
        if ($row === null) {
            throw new NotFoundException('DNSScope analysis not found.');
        }
        $caseId = (int) $row['case_id'];
        $this->caseService->getAuthorizedCase($ctx, $caseId, $request);

        $now = gmdate('Y-m-d H:i:s');
        $dtos = [];
        if ($row['query_kind'] === 'domain') {
            $dtos[] = new IocSightingDto($orgId, $caseId, null, 'dnsscope', 'domain', (string) $row['query_target'], (string) $row['query_target'], 'DNSScope queried domain', $now);
        }
        $records = json_decode((string) $row['records_json'], true) ?: [];
        foreach ($records as $rec) {
            if ($rec['type'] === 'A') {
                $dtos[] = new IocSightingDto($orgId, $caseId, null, 'dnsscope', 'ipv4', (string) $rec['value'], (string) $rec['value'], 'DNSScope A record', $now);
            } elseif ($rec['type'] === 'AAAA') {
                $dtos[] = new IocSightingDto($orgId, $caseId, null, 'dnsscope', 'ipv6', (string) $rec['value'], (string) $rec['value'], 'DNSScope AAAA record', $now);
            }
        }
        return $this->iocVault->recordSightings($dtos, $ctx->userId);
    }
}
