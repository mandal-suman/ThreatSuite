<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use ThreatSuite\Modules\DNSScope\DnsPolicyParser;
use ThreatSuite\Modules\DNSScope\DnsResolverService;
use ThreatSuite\Modules\EnvelopeX\Contracts\ParsedEmailMessage;

class AuthenticationService
{
    /** @var callable(string, string): array{status: string, records: list<string>} */
    private $dnsTxtResolver;

    /**
     * @param (callable(string, string): array{status: string, records: list<string>})|null $dnsLookup
     *        Receives ($name, $recordType) -> ['status' => 'ok'|'nxdomain'|'nodata'|'error', 'records' => list<string>]
     */
    public function __construct(?callable $dnsLookup = null, ?DnsResolverService $dnsService = null)
    {
        $this->dnsTxtResolver = $dnsLookup ?? static function (string $name, string $type) use ($dnsService): array {
            $resolver = $dnsService ?? new DnsResolverService();
            try {
                $res = $resolver->resolve($name, [$type], 'system');
                $vals = [];
                foreach ($res['records'] ?? [] as $r) {
                    $vals[] = (string) ($r['data'] ?? '');
                }
                return ['status' => $vals !== [] ? 'ok' : (strtolower((string) ($res['status'] ?? 'nodata'))), 'records' => $vals];
            } catch (\Throwable) {
                return ['status' => 'error', 'records' => []];
            }
        };
    }

    /**
     * Evaluate SPF, DKIM (cryptographic + header), DMARC (policy + alignment), and ARC chain independently.
     *
     * @param array<string, mixed> $headerIdentity
     * @return array{
     *   results: list<array<string, mixed>>,
     *   findings: list<array<string, mixed>>
     * }
     */
    public function evaluate(
        ParsedEmailMessage $parsed,
        array $headerIdentity,
        ?string $candidateSendingIp,
        string $rawEmailBytes,
        bool $enableLiveDns = true
    ): array {
        $now = gmdate('Y-m-d H:i:s');
        $fromDomain = $headerIdentity['from']['domain'] ?? null;
        $returnPathDomain = $headerIdentity['return_path']['domain'] ?? null;
        $spfDomain = $returnPathDomain ?? $fromDomain;

        $headersByLower = [];
        $rawHeadersOrdered = [];
        foreach ($parsed->headers as $h) {
            $headersByLower[$h['name_lower']][] = $h['raw_value'];
            $rawHeadersOrdered[] = ['name' => $h['name'], 'name_lower' => $h['name_lower'], 'raw_value' => $h['raw_value']];
        }

        $authResultsHdr = implode("\n", $headersByLower['authentication-results'] ?? []);
        $receivedSpfHdr = implode("\n", $headersByLower['received-spf'] ?? []);

        $results = [];
        $findings = [];

        // 1. SPF Evaluation
        $spfRes = $this->evaluateSpf($spfDomain, $candidateSendingIp, $fromDomain, $authResultsHdr, $receivedSpfHdr, $enableLiveDns, $now);
        $results[] = $spfRes;
        if (in_array($spfRes['verdict'], ['fail', 'softfail', 'permerror'], true)) {
            $findings[] = $this->authFinding(
                'auth_spf_' . $spfRes['verdict'],
                'SPF evaluation returned ' . strtoupper((string) $spfRes['verdict']),
                (string) ($spfRes['evaluated_domain'] ?? 'unknown'),
                'SPF',
                $spfRes['explanation'],
                $spfRes['verdict'] === 'fail' ? 'high' : 'medium',
                $spfRes['verdict'] === 'fail' ? 20 : 12
            );
        }

        // 2. DKIM Verification (each DKIM-Signature verified independently)
        $dkimHeaders = $headersByLower['dkim-signature'] ?? [];
        $dkimAnyPass = false;
        $dkimAnyAlignedPass = false;
        if ($dkimHeaders === []) {
            $hdrVerdict = $this->extractHeaderAuthVerdict($authResultsHdr, 'dkim') ?? 'none';
            $results[] = [
                'mechanism' => 'dkim',
                'selector' => null,
                'evaluated_domain' => null,
                'verdict' => $hdrVerdict,
                'alignment_status' => 'not_applicable',
                'evidence_source' => $authResultsHdr !== '' ? 'header_claimed' : 'unavailable',
                'policy_raw' => null,
                'details' => [],
                'explanation' => $hdrVerdict === 'none'
                    ? 'No DKIM-Signature header present on message.'
                    : "No DKIM-Signature header to cryptographically verify; Authentication-Results claimed '{$hdrVerdict}'.",
                'verified_at' => $now,
            ];
        } else {
            foreach ($dkimHeaders as $sigIdx => $sigVal) {
                $dkimRes = $this->verifyDkimSignature($sigVal, $sigIdx + 1, $rawHeadersOrdered, $rawEmailBytes, $fromDomain, $authResultsHdr, $enableLiveDns, $now);
                $results[] = $dkimRes;
                if ($dkimRes['verdict'] === 'pass') {
                    $dkimAnyPass = true;
                    if (in_array($dkimRes['alignment_status'], ['aligned_strict', 'aligned_relaxed'], true)) {
                        $dkimAnyAlignedPass = true;
                    }
                } elseif (in_array($dkimRes['verdict'], ['fail', 'permerror'], true)) {
                    $findings[] = $this->authFinding(
                        'auth_dkim_fail',
                        "DKIM signature #" . ($sigIdx + 1) . " verification failed ({$dkimRes['evaluated_domain']})",
                        (string) ($dkimRes['evaluated_domain'] ?? 'unknown'),
                        'DKIM-Signature',
                        $dkimRes['explanation'],
                        'high',
                        22
                    );
                }
            }
        }

        // 3. DMARC Evaluation (Live _dmarc policy + SPF/DKIM alignment)
        $spfAlignedPass = $spfRes['verdict'] === 'pass' && in_array($spfRes['alignment_status'], ['aligned_strict', 'aligned_relaxed'], true);
        $dmarcRes = $this->evaluateDmarc($fromDomain, $spfAlignedPass, $dkimAnyAlignedPass, $authResultsHdr, $enableLiveDns, $now);
        $results[] = $dmarcRes;
        if (in_array($dmarcRes['verdict'], ['fail', 'missing_policy'], true)) {
            $sev = $dmarcRes['verdict'] === 'fail' ? 'high' : 'low';
            $pts = $dmarcRes['verdict'] === 'fail' ? 20 : 6;
            $findings[] = $this->authFinding(
                'auth_dmarc_' . $dmarcRes['verdict'],
                $dmarcRes['verdict'] === 'fail' ? 'DMARC alignment check failed' : 'Sender domain lacks published DMARC policy',
                (string) ($fromDomain ?? 'unknown'),
                'DMARC',
                $dmarcRes['explanation'],
                $sev,
                $pts
            );
        }

        // 4. ARC Extension
        $arcRes = $this->evaluateArc($headersByLower, $now);
        $results[] = $arcRes;

        return ['results' => $results, 'findings' => $findings];
    }

    /** @return array<string, mixed> */
    private function evaluateSpf(
        ?string $spfDomain,
        ?string $sendingIp,
        ?string $fromDomain,
        string $authResultsHdr,
        string $receivedSpfHdr,
        bool $enableLiveDns,
        string $now
    ): array {
        $claimed = $this->extractHeaderAuthVerdict($authResultsHdr, 'spf') ?? $this->extractReceivedSpf($receivedSpfHdr);
        if ($spfDomain === null) {
            return [
                'mechanism' => 'spf',
                'selector' => null,
                'evaluated_domain' => null,
                'verdict' => 'none',
                'alignment_status' => 'not_applicable',
                'evidence_source' => 'unavailable',
                'policy_raw' => null,
                'details' => [],
                'explanation' => 'No Return-Path or From domain available for SPF evaluation.',
                'verified_at' => $now,
            ];
        }

        if ($enableLiveDns && $sendingIp !== null) {
            $lookups = 0;
            $eval = $this->evalSpfDomain($spfDomain, $sendingIp, $lookups, []);
            $policyParsed = $eval['policy_raw'] !== null ? DnsPolicyParser::parseSpf($eval['policy_raw']) : null;
            $alignment = $this->computeDomainAlignment($fromDomain, $spfDomain, 'relaxed');

            return [
                'mechanism' => 'spf',
                'selector' => null,
                'evaluated_domain' => $spfDomain,
                'verdict' => $eval['result'],
                'alignment_status' => $alignment,
                'evidence_source' => $eval['dns_ok'] ? 'live_dns_policy' : 'header_claimed',
                'policy_raw' => $eval['policy_raw'],
                'details' => [
                    'candidate_ip' => $sendingIp,
                    'dns_lookups_used' => $lookups,
                    'matched_mechanism' => $eval['matched_rule'],
                    'header_claimed' => $claimed,
                    'policy_issues' => $policyParsed['issues'] ?? [],
                ],
                'explanation' => $eval['reason'] . ($claimed !== null ? " (Header claimed: {$claimed}.)" : ''),
                'verified_at' => $now,
            ];
        }

        return [
            'mechanism' => 'spf',
            'selector' => null,
            'evaluated_domain' => $spfDomain,
            'verdict' => $claimed ?? 'none',
            'alignment_status' => $this->computeDomainAlignment($fromDomain, $spfDomain, 'relaxed'),
            'evidence_source' => $claimed !== null ? 'header_claimed' : 'unavailable',
            'policy_raw' => null,
            'details' => ['candidate_ip' => $sendingIp, 'header_claimed' => $claimed],
            'explanation' => $claimed !== null
                ? "Header Authentication-Results/Received-SPF claimed '{$claimed}'. Live SPF evaluation was unavailable (no external relay IP or live DNS disabled)."
                : 'No live relay IP or SPF header result present.',
            'verified_at' => $now,
        ];
    }

    /**
     * Recursive RFC 7208 SPF evaluator respecting 10-DNS-lookup limit.
     *
     * @param list<string> $visited
     * @return array{result: string, policy_raw: ?string, matched_rule: ?string, reason: string, dns_ok: bool}
     */
    private function evalSpfDomain(string $domain, string $ip, int &$lookups, array $visited): array
    {
        if (isset($visited[$domain])) {
            return ['result' => 'permerror', 'policy_raw' => null, 'matched_rule' => null, 'reason' => "SPF recursion loop on {$domain}.", 'dns_ok' => true];
        }
        $visited[$domain] = true;

        $txtRes = ($this->dnsTxtResolver)($domain, 'TXT');
        if ($txtRes['status'] === 'error') {
            return ['result' => 'temperror', 'policy_raw' => null, 'matched_rule' => null, 'reason' => "DNS lookup error querying TXT for {$domain}.", 'dns_ok' => false];
        }

        $spfRecords = array_values(array_filter($txtRes['records'], static fn (string $r): bool => str_starts_with(strtolower(trim($r)), 'v=spf1')));
        if (count($spfRecords) === 0) {
            return ['result' => 'none', 'policy_raw' => null, 'matched_rule' => null, 'reason' => "No v=spf1 TXT record published on {$domain}.", 'dns_ok' => true];
        }
        if (count($spfRecords) > 1) {
            return ['result' => 'permerror', 'policy_raw' => implode(' | ', $spfRecords), 'matched_rule' => null, 'reason' => "Multiple v=spf1 records violate RFC 7208 on {$domain}.", 'dns_ok' => true];
        }

        $spfRaw = trim($spfRecords[0]);
        $tokens = preg_split('/\s+/', $spfRaw) ?: [];
        $redirectTarget = null;

        foreach ($tokens as $tok) {
            if (strtolower($tok) === 'v=spf1' || $tok === '') {
                continue;
            }
            if (str_starts_with(strtolower($tok), 'redirect=')) {
                $redirectTarget = substr($tok, 9);
                continue;
            }
            if (str_starts_with(strtolower($tok), 'exp=')) {
                continue;
            }

            $qChar = '+';
            $body = $tok;
            if (in_array($tok[0], ['+', '-', '~', '?'], true)) {
                $qChar = $tok[0];
                $body = substr($tok, 1);
            }
            $verdictMap = ['+' => 'pass', '-' => 'fail', '~' => 'softfail', '?' => 'neutral'];
            $verdict = $verdictMap[$qChar] ?? 'neutral';

            $lowerBody = strtolower($body);
            if ($lowerBody === 'all') {
                return ['result' => $verdict, 'policy_raw' => $spfRaw, 'matched_rule' => $tok, 'reason' => "Matched SPF directive '{$tok}' on {$domain} for IP {$ip}.", 'dns_ok' => true];
            }

            if (str_starts_with($lowerBody, 'ip4:')) {
                $cidr = substr($body, 4);
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && $this->ip4Matches($ip, $cidr)) {
                    return ['result' => $verdict, 'policy_raw' => $spfRaw, 'matched_rule' => $tok, 'reason' => "IP {$ip} matched '{$tok}' in {$domain} SPF policy.", 'dns_ok' => true];
                }
                continue;
            }

            if (str_starts_with($lowerBody, 'ip6:')) {
                $cidr = substr($body, 4);
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false && $this->ip6Matches($ip, $cidr)) {
                    return ['result' => $verdict, 'policy_raw' => $spfRaw, 'matched_rule' => $tok, 'reason' => "IPv6 {$ip} matched '{$tok}' in {$domain} SPF policy.", 'dns_ok' => true];
                }
                continue;
            }

            if (str_starts_with($lowerBody, 'include:')) {
                if (++$lookups > 10) {
                    return ['result' => 'permerror', 'policy_raw' => $spfRaw, 'matched_rule' => $tok, 'reason' => 'SPF exceeded RFC 7208 10 DNS-lookup limit.', 'dns_ok' => true];
                }
                $incDomain = substr($body, 8);
                $sub = $this->evalSpfDomain($incDomain, $ip, $lookups, $visited);
                if ($sub['result'] === 'pass') {
                    return ['result' => $verdict, 'policy_raw' => $spfRaw, 'matched_rule' => $tok, 'reason' => "IP {$ip} matched included SPF policy '{$incDomain}' ({$sub['matched_rule']}).", 'dns_ok' => true];
                }
                if ($sub['result'] === 'permerror') {
                    return ['result' => 'permerror', 'policy_raw' => $spfRaw, 'matched_rule' => $tok, 'reason' => "Permerror in included domain {$incDomain}: {$sub['reason']}", 'dns_ok' => true];
                }
                continue;
            }

            if ($lowerBody === 'a' || str_starts_with($lowerBody, 'a:')) {
                if (++$lookups > 10) {
                    return ['result' => 'permerror', 'policy_raw' => $spfRaw, 'matched_rule' => $tok, 'reason' => 'SPF exceeded RFC 7208 10 DNS-lookup limit.', 'dns_ok' => true];
                }
                $target = str_contains($body, ':') ? explode(':', $body, 2)[1] : $domain;
                $target = explode('/', $target, 2)[0];
                $aRes = ($this->dnsTxtResolver)($target, filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? 'AAAA' : 'A');
                if (in_array(strtolower($ip), array_map('strtolower', $aRes['records']), true)) {
                    return ['result' => $verdict, 'policy_raw' => $spfRaw, 'matched_rule' => $tok, 'reason' => "IP {$ip} matched A/AAAA record of {$target}.", 'dns_ok' => true];
                }
                continue;
            }

            if ($lowerBody === 'mx' || str_starts_with($lowerBody, 'mx:')) {
                if (++$lookups > 10) {
                    return ['result' => 'permerror', 'policy_raw' => $spfRaw, 'matched_rule' => $tok, 'reason' => 'SPF exceeded RFC 7208 10 DNS-lookup limit.', 'dns_ok' => true];
                }
                $target = str_contains($body, ':') ? explode(':', $body, 2)[1] : $domain;
                $mxRes = ($this->dnsTxtResolver)($target, 'MX');
                foreach ($mxRes['records'] as $mxHost) {
                    $mxHostClean = rtrim(strtolower(preg_replace('/^\d+\s+/', '', trim($mxHost)) ?? $mxHost), '.');
                    $aRes = ($this->dnsTxtResolver)($mxHostClean, filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? 'AAAA' : 'A');
                    if (in_array(strtolower($ip), array_map('strtolower', $aRes['records']), true)) {
                        return ['result' => $verdict, 'policy_raw' => $spfRaw, 'matched_rule' => $tok, 'reason' => "IP {$ip} matched MX host {$mxHostClean} for {$target}.", 'dns_ok' => true];
                    }
                }
            }
        }

        if ($redirectTarget !== null) {
            if (++$lookups > 10) {
                return ['result' => 'permerror', 'policy_raw' => $spfRaw, 'matched_rule' => 'redirect=' . $redirectTarget, 'reason' => 'SPF exceeded 10 DNS-lookup limit on redirect.', 'dns_ok' => true];
            }
            return $this->evalSpfDomain($redirectTarget, $ip, $lookups, $visited);
        }

        return ['result' => 'neutral', 'policy_raw' => $spfRaw, 'matched_rule' => null, 'reason' => "No SPF mechanism matched IP {$ip} on {$domain}; defaulting to neutral.", 'dns_ok' => true];
    }

    /**
     * Real RFC 6376 DKIM cryptographic verification using selector DNS TXT key + OpenSSL RSA verify.
     *
     * @param list<array{name: string, name_lower: string, raw_value: string}> $rawHeaders
     * @return array<string, mixed>
     */
    private function verifyDkimSignature(
        string $sigValue,
        int $sigNum,
        array $rawHeaders,
        string $rawEmailBytes,
        ?string $fromDomain,
        string $authResultsHdr,
        bool $enableLiveDns,
        string $now
    ): array {
        $tags = $this->parseTagValueList($sigValue);
        $d = isset($tags['d']) ? strtolower(rtrim(trim($tags['d']), '.')) : null;
        $s = isset($tags['s']) ? trim($tags['s']) : null;
        $a = isset($tags['a']) ? strtolower(trim($tags['a'])) : 'rsa-sha256';
        $c = isset($tags['c']) ? strtolower(trim($tags['c'])) : 'simple/simple';
        $hList = isset($tags['h']) ? array_map(static fn (string $x): string => strtolower(trim($x)), explode(':', $tags['h'])) : [];
        $bh = isset($tags['bh']) ? preg_replace('/\s+/', '', $tags['bh']) : '';
        $b = isset($tags['b']) ? preg_replace('/\s+/', '', $tags['b']) : '';

        $alignment = $this->computeDomainAlignment($fromDomain, $d, 'relaxed');

        if ($d === null || $s === null || $bh === '' || $b === '') {
            return [
                'mechanism' => 'dkim',
                'selector' => $s,
                'evaluated_domain' => $d,
                'verdict' => 'permerror',
                'alignment_status' => $alignment,
                'evidence_source' => 'live_dns_crypto',
                'policy_raw' => $sigValue,
                'details' => ['signature_index' => $sigNum, 'algorithm' => $a, 'canonicalization' => $c],
                'explanation' => "DKIM-Signature #{$sigNum} is missing required RFC 6376 tags (d, s, bh, or b).",
                'verified_at' => $now,
            ];
        }

        // Split raw email bytes at first CRLFCRLF or LFLF to preserve original canonical body bytes
        $bodyStart = strpos($rawEmailBytes, "\r\n\r\n");
        $bodyBytes = $bodyStart !== false
            ? substr($rawEmailBytes, $bodyStart + 4)
            : (($lfPos = strpos($rawEmailBytes, "\n\n")) !== false ? str_replace("\n", "\r\n", substr($rawEmailBytes, $lfPos + 2)) : '');

        [$hdrCanon, $bodyCanon] = str_contains($c, '/') ? explode('/', $c, 2) : [$c, 'simple'];
        $algoHash = str_ends_with($a, 'sha1') ? 'sha1' : 'sha256';
        $opensslAlgo = str_ends_with($a, 'sha1') ? OPENSSL_ALGO_SHA1 : OPENSSL_ALGO_SHA256;

        // Canonicalize body and compare bh
        $canonBodyStr = $this->canonicalizeBody($bodyBytes, $bodyCanon);
        if (isset($tags['l']) && is_numeric($tags['l'])) {
            $canonBodyStr = substr($canonBodyStr, 0, max(0, (int) $tags['l']));
        }
        $computedBh = base64_encode(hash($algoHash, $canonBodyStr, true));
        $bodyHashMatch = hash_equals((string) $bh, $computedBh);

        if (!$bodyHashMatch) {
            return [
                'mechanism' => 'dkim',
                'selector' => $s,
                'evaluated_domain' => $d,
                'verdict' => 'fail',
                'alignment_status' => $alignment,
                'evidence_source' => 'live_dns_crypto',
                'policy_raw' => $sigValue,
                'details' => ['signature_index' => $sigNum, 'algorithm' => $a, 'canonicalization' => $c, 'body_hash_match' => false],
                'explanation' => "DKIM-Signature #{$sigNum} body hash (bh=) mismatch: message body altered after signing by {$d} (selector {$s}).",
                'verified_at' => $now,
            ];
        }

        if (!$enableLiveDns) {
            return [
                'mechanism' => 'dkim',
                'selector' => $s,
                'evaluated_domain' => $d,
                'verdict' => $this->extractHeaderAuthVerdict($authResultsHdr, 'dkim') ?? 'present_unverified',
                'alignment_status' => $alignment,
                'evidence_source' => 'header_claimed',
                'policy_raw' => null,
                'details' => ['signature_index' => $sigNum, 'body_hash_match' => true, 'signed_headers' => $hList],
                'explanation' => "Body hash (bh=) matches, but live DNS public-key lookup for {$s}._domainkey.{$d} was skipped.",
                'verified_at' => $now,
            ];
        }

        $keyQuery = "{$s}._domainkey.{$d}";
        $dnsKey = ($this->dnsTxtResolver)($keyQuery, 'TXT');
        if ($dnsKey['status'] !== 'ok' || $dnsKey['records'] === []) {
            return [
                'mechanism' => 'dkim',
                'selector' => $s,
                'evaluated_domain' => $d,
                'verdict' => $dnsKey['status'] === 'error' ? 'temperror' : 'permerror',
                'alignment_status' => $alignment,
                'evidence_source' => 'live_dns_crypto',
                'policy_raw' => null,
                'details' => ['signature_index' => $sigNum, 'key_query' => $keyQuery, 'dns_status' => $dnsKey['status']],
                'explanation' => "Unable to retrieve DKIM public key TXT record at {$keyQuery} (status: {$dnsKey['status']}).",
                'verified_at' => $now,
            ];
        }

        $keyTags = $this->parseTagValueList(implode('', $dnsKey['records']));
        $pubBase64 = preg_replace('/\s+/', '', (string) ($keyTags['p'] ?? '')) ?? '';
        if ($pubBase64 === '') {
            return [
                'mechanism' => 'dkim',
                'selector' => $s,
                'evaluated_domain' => $d,
                'verdict' => 'fail',
                'alignment_status' => $alignment,
                'evidence_source' => 'live_dns_crypto',
                'policy_raw' => implode(' ', $dnsKey['records']),
                'details' => ['signature_index' => $sigNum, 'key_query' => $keyQuery, 'revoked' => true],
                'explanation' => "DKIM key at {$keyQuery} has empty p= (revoked key per RFC 6376).",
                'verified_at' => $now,
            ];
        }

        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split($pubBase64, 64, "\n") . "-----END PUBLIC KEY-----\n";
        $pubKey = @openssl_pkey_get_public($pem);
        if ($pubKey === false) {
            return [
                'mechanism' => 'dkim',
                'selector' => $s,
                'evaluated_domain' => $d,
                'verdict' => 'permerror',
                'alignment_status' => $alignment,
                'evidence_source' => 'live_dns_crypto',
                'policy_raw' => implode(' ', $dnsKey['records']),
                'details' => ['signature_index' => $sigNum, 'key_query' => $keyQuery],
                'explanation' => "Invalid RSA/ASN.1 public key syntax returned at {$keyQuery}.",
                'verified_at' => $now,
            ];
        }

        $signingData = $this->buildDkimSigningInput($hList, $rawHeaders, $sigValue, $hdrCanon);
        $sigRaw = base64_decode((string) $b, true);
        if ($sigRaw === false) {
            return [
                'mechanism' => 'dkim',
                'selector' => $s,
                'evaluated_domain' => $d,
                'verdict' => 'permerror',
                'alignment_status' => $alignment,
                'evidence_source' => 'live_dns_crypto',
                'policy_raw' => $sigValue,
                'details' => ['signature_index' => $sigNum],
                'explanation' => "DKIM-Signature #{$sigNum} contains invalid Base64 signature bytes.",
                'verified_at' => $now,
            ];
        }

        $verified = openssl_verify($signingData, $sigRaw, $pubKey, $opensslAlgo);
        $verdict = match ($verified) {
            1 => 'pass',
            0 => 'fail',
            default => 'temperror',
        };

        return [
            'mechanism' => 'dkim',
            'selector' => $s,
            'evaluated_domain' => $d,
            'verdict' => $verdict,
            'alignment_status' => $alignment,
            'evidence_source' => 'live_dns_crypto',
            'policy_raw' => implode(' ', $dnsKey['records']),
            'details' => [
                'signature_index' => $sigNum,
                'key_query' => $keyQuery,
                'algorithm' => $a,
                'canonicalization' => $c,
                'signed_headers' => $hList,
                'body_hash_match' => true,
            ],
            'explanation' => $verdict === 'pass'
                ? "Cryptographic {$a} DKIM signature verified against {$keyQuery} (body & signed headers intact)."
                : "Cryptographic {$a} DKIM signature check failed against {$keyQuery}.",
            'verified_at' => $now,
        ];
    }

    /** @return array<string, mixed> */
    private function evaluateDmarc(
        ?string $fromDomain,
        bool $spfAlignedPass,
        bool $dkimAlignedPass,
        string $authResultsHdr,
        bool $enableLiveDns,
        string $now
    ): array {
        $claimed = $this->extractHeaderAuthVerdict($authResultsHdr, 'dmarc');
        if ($fromDomain === null) {
            return [
                'mechanism' => 'dmarc',
                'selector' => '_dmarc',
                'evaluated_domain' => null,
                'verdict' => 'none',
                'alignment_status' => 'not_applicable',
                'evidence_source' => 'unavailable',
                'policy_raw' => null,
                'details' => [],
                'explanation' => 'No From domain available for DMARC evaluation.',
                'verified_at' => $now,
            ];
        }

        if (!$enableLiveDns) {
            return [
                'mechanism' => 'dmarc',
                'selector' => '_dmarc',
                'evaluated_domain' => $fromDomain,
                'verdict' => $claimed ?? 'none',
                'alignment_status' => ($spfAlignedPass || $dkimAlignedPass) ? 'aligned_relaxed' : 'unaligned',
                'evidence_source' => $claimed !== null ? 'header_claimed' : 'unavailable',
                'policy_raw' => null,
                'details' => ['header_claimed' => $claimed],
                'explanation' => 'Header-claimed DMARC verdict; live _dmarc lookup skipped.',
                'verified_at' => $now,
            ];
        }

        $dmarcHost = '_dmarc.' . $fromDomain;
        $txtRes = ($this->dnsTxtResolver)($dmarcHost, 'TXT');
        $rawRecord = null;
        foreach ($txtRes['records'] as $rec) {
            if (stripos($rec, 'v=DMARC1') !== false) {
                $rawRecord = $rec;
                break;
            }
        }
        // Fallback check organizational parent domain per RFC 7489
        $parts = explode('.', $fromDomain);
        if ($rawRecord === null && count($parts) > 2) {
            $orgDom = implode('.', array_slice($parts, -2));
            $parentRes = ($this->dnsTxtResolver)('_dmarc.' . $orgDom, 'TXT');
            foreach ($parentRes['records'] as $rec) {
                if (stripos($rec, 'v=DMARC1') !== false) {
                    $rawRecord = $rec;
                    $dmarcHost = '_dmarc.' . $orgDom;
                    break;
                }
            }
        }

        if ($rawRecord === null) {
            return [
                'mechanism' => 'dmarc',
                'selector' => '_dmarc',
                'evaluated_domain' => $fromDomain,
                'verdict' => 'missing_policy',
                'alignment_status' => 'unaligned',
                'evidence_source' => 'live_dns_policy',
                'policy_raw' => null,
                'details' => ['header_claimed' => $claimed, 'spf_aligned_pass' => $spfAlignedPass, 'dkim_aligned_pass' => $dkimAlignedPass],
                'explanation' => "No _dmarc TXT policy found for {$fromDomain}.",
                'verified_at' => $now,
            ];
        }

        $parsedDmarc = DnsPolicyParser::parseDmarc($rawRecord);
        $policy = (string) ($parsedDmarc['policy'] ?? 'none');
        $dmarcPass = $spfAlignedPass || $dkimAlignedPass;

        return [
            'mechanism' => 'dmarc',
            'selector' => $dmarcHost,
            'evaluated_domain' => $fromDomain,
            'verdict' => $dmarcPass ? 'pass' : 'fail',
            'alignment_status' => $dmarcPass ? 'aligned_relaxed' : 'unaligned',
            'evidence_source' => 'live_dns_policy',
            'policy_raw' => $rawRecord,
            'details' => [
                'policy' => $policy,
                'adkim' => $parsedDmarc['adkim'] ?? 'r',
                'aspf' => $parsedDmarc['aspf'] ?? 'r',
                'pct' => $parsedDmarc['pct'] ?? 100,
                'spf_aligned_pass' => $spfAlignedPass,
                'dkim_aligned_pass' => $dkimAlignedPass,
                'header_claimed' => $claimed,
            ],
            'explanation' => $dmarcPass
                ? "DMARC passed via aligned authentication (policy p={$policy} from {$dmarcHost})."
                : "DMARC failed: neither SPF nor DKIM passed with domain alignment (published policy p={$policy}).",
            'verified_at' => $now,
        ];
    }

    /**
     * Inspect Authenticated Received Chain (ARC-Seal, ARC-Message-Signature, ARC-Authentication-Results).
     *
     * @param array<string, list<string>> $headersByLower
     * @return array<string, mixed>
     */
    private function evaluateArc(array $headersByLower, string $now): array
    {
        $seals = $headersByLower['arc-seal'] ?? [];
        $msgs = $headersByLower['arc-message-signature'] ?? [];
        $aar = $headersByLower['arc-authentication-results'] ?? [];

        if ($seals === [] && $msgs === [] && $aar === []) {
            return [
                'mechanism' => 'arc',
                'selector' => null,
                'evaluated_domain' => null,
                'verdict' => 'none',
                'alignment_status' => 'not_applicable',
                'evidence_source' => 'arc_chain',
                'policy_raw' => null,
                'details' => ['sets' => 0],
                'explanation' => 'No Authenticated Received Chain (ARC) headers present.',
                'verified_at' => $now,
            ];
        }

        $chainStatus = 'present';
        $cvValues = [];
        $domains = [];
        foreach ($seals as $s) {
            $tags = $this->parseTagValueList($s);
            if (!empty($tags['cv'])) {
                $cvValues[] = strtolower($tags['cv']);
            }
            if (!empty($tags['d'])) {
                $domains[] = strtolower($tags['d']);
            }
        }
        $latestCv = $cvValues[0] ?? 'unknown';
        $complete = count($seals) === count($msgs) && count($seals) === count($aar) && count($seals) > 0;
        $verdict = !$complete ? 'incomplete' : ($latestCv === 'fail' ? 'fail' : ($latestCv === 'pass' ? 'pass' : 'present'));

        return [
            'mechanism' => 'arc',
            'selector' => null,
            'evaluated_domain' => $domains[0] ?? null,
            'verdict' => $verdict,
            'alignment_status' => 'not_applicable',
            'evidence_source' => 'arc_chain',
            'policy_raw' => implode("\n", $seals),
            'details' => ['seal_count' => count($seals), 'ams_count' => count($msgs), 'aar_count' => count($aar), 'cv_values' => $cvValues],
            'explanation' => $complete
                ? "Detected " . count($seals) . " complete ARC set(s) (latest chain validation cv={$latestCv})."
                : 'Partial/mismatched ARC header sets detected.',
            'verified_at' => $now,
        ];
    }

    /** @return array<string, string> */
    private function parseTagValueList(string $str): array
    {
        $out = [];
        foreach (explode(';', $str) as $part) {
            if (str_contains($part, '=')) {
                [$k, $v] = explode('=', $part, 2);
                $out[strtolower(trim($k))] = trim($v);
            }
        }
        return $out;
    }

    private function canonicalizeBody(string $body, string $mode): string
    {
        $body = str_replace("\r\n", "\n", $body);
        $body = str_replace("\n", "\r\n", $body);

        if ($mode === 'relaxed') {
            $lines = explode("\r\n", $body);
            $outLines = [];
            foreach ($lines as $line) {
                $line = preg_replace('/[ \t]+/', ' ', rtrim($line, " \t")) ?? $line;
                $outLines[] = $line;
            }
            $body = implode("\r\n", $outLines);
            $body = rtrim($body, "\r\n") . "\r\n";
            if ($body === "\r\n") {
                return '';
            }
            return $body;
        }

        // simple canonicalization: trim trailing empty CRLFs down to single CRLF
        $trimmed = rtrim($body, "\r\n");
        return $trimmed === '' ? "\r\n" : $trimmed . "\r\n";
    }

    /**
     * Build DKIM canonicalized header input string in exact reverse-lookup order (RFC 6376 §5.4).
     *
     * @param list<string> $signedHeaderNames
     * @param list<array{name: string, name_lower: string, raw_value: string}> $rawHeaders
     */
    private function buildDkimSigningInput(array $signedHeaderNames, array $rawHeaders, string $dkimSigVal, string $hdrMode): string
    {
        // Consume headers bottom-up per RFC 6376 when header names repeat
        $consumed = [];
        $lines = [];
        foreach ($signedHeaderNames as $target) {
            $target = strtolower(trim($target));
            if ($target === '' || $target === 'dkim-signature') {
                continue;
            }
            for ($i = count($rawHeaders) - 1; $i >= 0; $i--) {
                if (isset($consumed[$i])) {
                    continue;
                }
                if ($rawHeaders[$i]['name_lower'] === $target) {
                    $consumed[$i] = true;
                    $lines[] = $this->canonicalizeHeader($rawHeaders[$i]['name'], $rawHeaders[$i]['raw_value'], $hdrMode);
                    break;
                }
            }
        }
        // Finally append DKIM-Signature header with b= value stripped
        $strippedSig = preg_replace('/(\bb\s*=\s*)[^;]+/i', '$1', $dkimSigVal) ?? $dkimSigVal;
        $sigLine = $this->canonicalizeHeader('DKIM-Signature', $strippedSig, $hdrMode);
        $sigLine = rtrim($sigLine, "\r\n");

        return implode("\r\n", $lines) . ($lines !== [] ? "\r\n" : '') . $sigLine;
    }

    private function canonicalizeHeader(string $name, string $val, string $mode): string
    {
        if ($mode === 'relaxed') {
            $nameLower = strtolower(trim($name));
            $unfolded = preg_replace('/\r?\n[ \t]+/', ' ', $val) ?? $val;
            $collapsed = trim(preg_replace('/[ \t]+/', ' ', $unfolded) ?? $unfolded);
            return $nameLower . ':' . $collapsed;
        }
        return $name . ': ' . $val;
    }

    private function computeDomainAlignment(?string $fromDomain, ?string $evalDomain, string $mode): string
    {
        if ($fromDomain === null || $evalDomain === null) {
            return 'not_applicable';
        }
        if ($fromDomain === $evalDomain) {
            return 'aligned_strict';
        }
        if ($mode === 'relaxed' && (str_ends_with($fromDomain, '.' . $evalDomain) || str_ends_with($evalDomain, '.' . $fromDomain))) {
            return 'aligned_relaxed';
        }
        return 'unaligned';
    }

    private function extractHeaderAuthVerdict(string $text, string $mech): ?string
    {
        if ($text !== '' && preg_match('/\b' . preg_quote($mech, '/') . '=([a-z]+)/i', $text, $m) === 1) {
            return strtolower($m[1]);
        }
        return null;
    }

    private function extractReceivedSpf(string $text): ?string
    {
        if ($text !== '' && preg_match('/^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i', trim($text), $m) === 1) {
            return strtolower($m[1]);
        }
        return null;
    }

    private function ip4Matches(string $ip, string $cidr): bool
    {
        if (!str_contains($cidr, '/')) {
            return $ip === $cidr;
        }
        [$net, $bitsStr] = explode('/', $cidr, 2);
        $bits = (int) $bitsStr;
        $ipL = ip2long($ip);
        $netL = ip2long($net);
        if ($ipL === false || $netL === false || $bits < 0 || $bits > 32) {
            return false;
        }
        $mask = $bits === 0 ? 0 : (-1 << (32 - $bits));
        return ($ipL & $mask) === ($netL & $mask);
    }

    private function ip6Matches(string $ip, string $cidr): bool
    {
        if (!str_contains($cidr, '/')) {
            return inet_pton($ip) === inet_pton($cidr);
        }
        [$net, $bitsStr] = explode('/', $cidr, 2);
        $bits = (int) $bitsStr;
        $ipBin = @inet_pton($ip);
        $netBin = @inet_pton($net);
        if ($ipBin === false || $netBin === false || $bits < 0 || $bits > 128) {
            return false;
        }
        $bytes = intdiv($bits, 8);
        $rem = $bits % 8;
        if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($netBin, 0, $bytes)) {
            return false;
        }
        if ($rem > 0) {
            $mask = (0xFF << (8 - $rem)) & 0xFF;
            if ((ord($ipBin[$bytes]) & $mask) !== (ord($netBin[$bytes]) & $mask)) {
                return false;
            }
        }
        return true;
    }

    /** @return array<string, mixed> */
    private function authFinding(string $code, string $title, string $observed, string $location, string $explanation, string $severity, int $points): array
    {
        return [
            'category' => 'authentication',
            'code' => $code,
            'title' => $title,
            'observed_value' => $observed,
            'normalized_value' => strtolower($observed),
            'source_location' => $location,
            'technical_result' => $title,
            'severity' => $severity,
            'confidence' => 85,
            'evidence_ref' => $location,
            'explanation' => $explanation,
            'risk_points' => $points,
            'analyzer_version' => EmailParserService::VERSION,
        ];
    }
}
