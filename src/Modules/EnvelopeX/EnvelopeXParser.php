<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use DateTimeImmutable;
use DateTimeZone;
use DOMDocument;
use ThreatSuite\Contracts\IocSightingDto;
use ThreatSuite\Contracts\ParserInterface;
use ThreatSuite\Contracts\ParserResult;
use ThreatSuite\Modules\IOCVault\IocNormalizer;

final class EnvelopeXParser implements ParserInterface
{
    public const VERSION = '1.0.0';
    private const MAX_MIME_DEPTH = 8;
    private const MAX_DECODED_BYTES = 2097152; // 2 MB per part

    public function moduleKey(): string
    {
        return 'envelopex';
    }

    public function parserVersion(): string
    {
        return self::VERSION;
    }

    /** @return list<string> */
    public function supportedFormats(): array
    {
        return ['eml', 'headers'];
    }

    /** @param array<string, mixed> $context */
    public function parseFile(string $quarantinedFilePath, array $context = []): ParserResult
    {
        $start = hrtime(true);
        $raw = file_get_contents($quarantinedFilePath);
        if ($raw === false) {
            return new ParserResult(
                $this->moduleKey(),
                self::VERSION,
                'failed',
                errors: ['Unable to read quarantined email file.'],
                durationMs: (int) round((hrtime(true) - $start) / 1_000_000)
            );
        }
        return $this->parseRawContent($raw, $context);
    }

    /** @param array<string, mixed> $context */
    public function parseRawContent(string $rawEmail, array $context = []): ParserResult
    {
        $start = hrtime(true);
        $orgId = (int) ($context['organization_id'] ?? 0);
        $caseId = isset($context['case_id']) ? (int) $context['case_id'] : null;
        $artifactId = isset($context['artifact_id']) ? (int) $context['artifact_id'] : null;
        $observedAt = gmdate('Y-m-d H:i:s');

        // Split headers and body at first blank line (CRLFCRLF or LFLF)
        $normalized = str_replace(["\r\n", "\r"], "\n", $rawEmail);
        $splitPos = strpos($normalized, "\n\n");
        if ($splitPos === false) {
            $headerBlock = $normalized;
            $bodyBlock = '';
        } else {
            $headerBlock = substr($normalized, 0, $splitPos);
            $bodyBlock = substr($normalized, $splitPos + 2);
        }

        $headers = $this->parseHeaders($headerBlock);
        $fromParsed = $this->parseAddressField($this->firstHeader($headers, 'from'));
        $senderParsed = $this->parseAddressField($this->firstHeader($headers, 'sender'));
        $returnPathParsed = $this->parseAddressField($this->firstHeader($headers, 'return-path'));
        $replyToParsed = $this->parseAddressField($this->firstHeader($headers, 'reply-to'));

        $receivedRaw = $headers['received'] ?? [];
        $receivedHops = $this->parseReceivedChain($receivedRaw);
        $authSummary = $this->parseAuthentication($headers, $fromParsed['domain']);

        $links = [];
        $attachments = [];
        $errors = [];

        $contentType = $this->firstHeader($headers, 'content-type') ?? 'text/plain; charset=utf-8';
        $cte = $this->firstHeader($headers, 'content-transfer-encoding') ?? '7bit';
        $this->walkMimeEntity($contentType, $cte, $bodyBlock, 0, $links, $attachments, $errors);

        // Extract candidate IPs from Received hops
        $ips = [];
        $seenIps = [];
        foreach ($receivedHops as $hop) {
            foreach ($hop['ips'] as $ip) {
                if (!isset($seenIps[$ip])) {
                    $seenIps[$ip] = true;
                    $ips[] = [
                        'ip' => $ip,
                        'is_private_or_reserved' => IocNormalizer::isPrivateOrReservedIp($ip),
                        'source' => 'Received hop #' . $hop['hop_index'],
                    ];
                }
            }
        }

        // Deduplicate extracted links preserving anchor text + destination
        $uniqueLinks = $this->deduplicateLinks($links);

        // Generate explainable findings (EX-12)
        $findings = $this->buildFindings(
            $fromParsed,
            $senderParsed,
            $returnPathParsed,
            $replyToParsed,
            $authSummary,
            $receivedHops,
            $uniqueLinks,
            $attachments
        );

        // Build Sighting DTOs (not persisted until analyst or workflow records them)
        $sightings = [];
        if ($fromParsed['email'] !== null) {
            $sightings[] = new IocSightingDto($orgId, $caseId, $artifactId, 'envelopex', 'email', $fromParsed['email'], strtolower($fromParsed['email']), 'From header', $observedAt);
        }
        if ($fromParsed['domain'] !== null) {
            $sightings[] = new IocSightingDto($orgId, $caseId, $artifactId, 'envelopex', 'domain', $fromParsed['domain'], strtolower($fromParsed['domain']), 'From domain', $observedAt);
        }
        if ($replyToParsed['domain'] !== null && $replyToParsed['domain'] !== $fromParsed['domain']) {
            $sightings[] = new IocSightingDto($orgId, $caseId, $artifactId, 'envelopex', 'domain', $replyToParsed['domain'], strtolower($replyToParsed['domain']), 'Reply-To domain', $observedAt);
        }
        if ($returnPathParsed['domain'] !== null && $returnPathParsed['domain'] !== $fromParsed['domain']) {
            $sightings[] = new IocSightingDto($orgId, $caseId, $artifactId, 'envelopex', 'domain', $returnPathParsed['domain'], strtolower($returnPathParsed['domain']), 'Return-Path domain', $observedAt);
        }
        foreach ($ips as $ipInfo) {
            $ipType = str_contains($ipInfo['ip'], ':') ? 'ipv6' : 'ipv4';
            $sightings[] = new IocSightingDto($orgId, $caseId, $artifactId, 'envelopex', $ipType, $ipInfo['ip'], $ipInfo['ip'], $ipInfo['source'], $observedAt);
        }
        foreach ($uniqueLinks as $link) {
            $sightings[] = new IocSightingDto($orgId, $caseId, $artifactId, 'envelopex', 'url', $link['url'], $link['url'], $link['extracted_from'], $observedAt);
            if ($link['domain'] !== null && filter_var($link['domain'], FILTER_VALIDATE_IP) === false) {
                $sightings[] = new IocSightingDto($orgId, $caseId, $artifactId, 'envelopex', 'domain', $link['domain'], strtolower($link['domain']), $link['extracted_from'] . ' host', $observedAt);
            }
        }
        foreach ($attachments as $att) {
            if (!empty($att['sha256'])) {
                $sightings[] = new IocSightingDto($orgId, $caseId, $artifactId, 'envelopex', 'sha256', $att['sha256'], $att['sha256'], 'Attachment: ' . $att['filename'], $observedAt);
            }
        }

        $durationMs = (int) round((hrtime(true) - $start) / 1_000_000);
        $status = $errors !== [] ? 'partial' : 'completed';

        return new ParserResult(
            moduleKey: $this->moduleKey(),
            parserVersion: self::VERSION,
            status: $status,
            structuredData: [
                'subject' => $this->decodeMimeHeader($this->firstHeader($headers, 'subject') ?? ''),
                'date' => $this->firstHeader($headers, 'date'),
                'message_id' => $this->firstHeader($headers, 'message-id'),
                'to' => $this->firstHeader($headers, 'to'),
                'cc' => $this->firstHeader($headers, 'cc'),
                'in_reply_to' => $this->firstHeader($headers, 'in-reply-to'),
                'references' => $this->firstHeader($headers, 'references'),
                'from' => $fromParsed,
                'sender' => $senderParsed,
                'return_path' => $returnPathParsed,
                'reply_to' => $replyToParsed,
                'headers' => $headers,
                'received_hops' => $receivedHops,
                'auth_summary' => $authSummary,
                'urls' => $uniqueLinks,
                'attachments' => $attachments,
                'ips' => $ips,
            ],
            sightings: $sightings,
            findings: $findings,
            qualityMetrics: [
                'header_count' => count($headers),
                'received_hops' => count($receivedHops),
                'url_count' => count($uniqueLinks),
                'attachment_count' => count($attachments),
                'ip_count' => count($ips),
            ],
            errors: $errors,
            durationMs: $durationMs
        );
    }

    /** @return array<string, list<string>> */
    private function parseHeaders(string $headerBlock): array
    {
        $lines = explode("\n", $headerBlock);
        $unfolded = [];
        foreach ($lines as $line) {
            if ($line === '') {
                continue;
            }
            if (($line[0] === ' ' || $line[0] === "\t") && $unfolded !== []) {
                $unfolded[count($unfolded) - 1] .= ' ' . ltrim($line);
            } else {
                $unfolded[] = $line;
            }
        }

        $headers = [];
        foreach ($unfolded as $line) {
            $colon = strpos($line, ':');
            if ($colon === false || $colon === 0) {
                continue;
            }
            $name = strtolower(trim(substr($line, 0, $colon)));
            $val = trim(substr($line, $colon + 1));
            $headers[$name][] = $val;
        }
        return $headers;
    }

    /** @param array<string, list<string>> $headers */
    private function firstHeader(array $headers, string $name): ?string
    {
        return $headers[strtolower($name)][0] ?? null;
    }

    /** @return array{raw: ?string, display_name: ?string, email: ?string, domain: ?string, has_non_ascii: bool} */
    private function parseAddressField(?string $raw): array
    {
        if ($raw === null || trim($raw) === '') {
            return ['raw' => null, 'display_name' => null, 'email' => null, 'domain' => null, 'has_non_ascii' => false];
        }
        $decoded = $this->decodeMimeHeader($raw);
        $email = null;
        $displayName = null;

        if (preg_match('/^(.*)<([^<>\s]+@[^<>\s]+)>\s*$/s', $decoded, $m) === 1) {
            $displayName = trim($m[1], " \t\"'");
            $email = trim($m[2]);
        } elseif (preg_match('/([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})/', $decoded, $m) === 1) {
            $email = trim($m[1]);
        }

        $domain = null;
        if ($email !== null && str_contains($email, '@')) {
            $domain = strtolower(explode('@', $email, 2)[1]);
        }

        $hasNonAscii = preg_match('/[^\x20-\x7E]/', $decoded) === 1;

        return [
            'raw' => $decoded,
            'display_name' => $displayName !== '' ? $displayName : null,
            'email' => $email,
            'domain' => $domain,
            'has_non_ascii' => $hasNonAscii,
        ];
    }

    /**
     * @param list<string> $receivedHeaders
     * @return list<array<string, mixed>>
     */
    private function parseReceivedChain(array $receivedHeaders): array
    {
        $hops = [];
        $total = count($receivedHeaders);
        foreach ($receivedHeaders as $idx => $raw) {
            $ips = [];
            if (preg_match_all('/\b(\d{1,3}(?:\.\d{1,3}){3})\b/', $raw, $m4)) {
                foreach ($m4[1] as $candidate) {
                    if (filter_var($candidate, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                        $ips[] = $candidate;
                    }
                }
            }
            if (preg_match_all('/\[(?:IPv6:)?([0-9a-fA-F:]+)\]/', $raw, $m6)) {
                foreach ($m6[1] as $candidate6) {
                    if (filter_var($candidate6, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                        $ips[] = strtolower($candidate6);
                    }
                }
            }
            $ips = array_values(array_unique($ips));

            $fromHost = null;
            if (preg_match('/\bfrom\s+([^\s(]+)/i', $raw, $mf) === 1) {
                $fromHost = $mf[1];
            }
            $byHost = null;
            if (preg_match('/\bby\s+([^\s(;]+)/i', $raw, $mb) === 1) {
                $byHost = $mb[1];
            }

            $tsRaw = null;
            $tsUtc = null;
            if (str_contains($raw, ';')) {
                $parts = explode(';', $raw);
                $tsRaw = trim((string) end($parts));
                try {
                    $dt = new DateTimeImmutable($tsRaw);
                    $tsUtc = $dt->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
                } catch (\Throwable) {
                    $tsUtc = null;
                }
            }

            $hops[] = [
                'hop_index' => $idx + 1,
                'chronological_order' => $total - $idx,
                'from_host' => $fromHost,
                'by_host' => $byHost,
                'ips' => $ips,
                'timestamp_raw' => $tsRaw,
                'timestamp_utc' => $tsUtc,
                'raw' => $raw,
                'clock_skew_warning' => false,
            ];
        }

        // Check chronological sequence (top Received header is newest; bottom is oldest)
        $prevTs = null;
        for ($i = count($hops) - 1; $i >= 0; $i--) {
            if ($hops[$i]['timestamp_utc'] !== null) {
                $curr = strtotime((string) $hops[$i]['timestamp_utc'] . ' UTC');
                if ($prevTs !== null && $curr !== false && ($curr + 300) < $prevTs) {
                    $hops[$i]['clock_skew_warning'] = true;
                }
                if ($curr !== false) {
                    $prevTs = $curr;
                }
            }
        }

        return $hops;
    }

    /** @param array<string, list<string>> $headers
     *  @return array<string, mixed>
     */
    private function parseAuthentication(array $headers, ?string $fromDomain): array
    {
        $authResults = implode("\n", $headers['authentication-results'] ?? []);
        $receivedSpf = implode("\n", $headers['received-spf'] ?? []);
        $dkimSigs = $headers['dkim-signature'] ?? [];

        $spf = $this->extractAuthVerdict($authResults, 'spf') ?? $this->extractReceivedSpfVerdict($receivedSpf);
        $dkim = $this->extractAuthVerdict($authResults, 'dkim');
        $dmarc = $this->extractAuthVerdict($authResults, 'dmarc');

        $dkimDomain = null;
        if (preg_match('/\bd=([^;\s]+)/i', implode(' ', $dkimSigs), $md) === 1) {
            $dkimDomain = strtolower(trim($md[1]));
        } elseif (preg_match('/header\.d=([^\s;]+)/i', $authResults, $md2) === 1) {
            $dkimDomain = strtolower(trim($md2[1]));
        }

        $spfDomain = null;
        if (preg_match('/smtp\.mailfrom=([^;\s]+)/i', $authResults, $ms) === 1) {
            $val = strtolower(trim($ms[1]));
            $spfDomain = str_contains($val, '@') ? explode('@', $val, 2)[1] : $val;
        }

        return [
            'spf' => [
                'verdict' => $spf ?? 'none',
                'domain' => $spfDomain,
                'aligned_with_from' => $this->isOrgDomainAligned($fromDomain, $spfDomain),
                'trust_note' => 'Header-claimed outcome only; verify live SPF policy in DNSScope (Release 3).',
            ],
            'dkim' => [
                'verdict' => $dkim ?? ($dkimSigs !== [] ? 'present_unverified' : 'none'),
                'domain' => $dkimDomain,
                'aligned_with_from' => $this->isOrgDomainAligned($fromDomain, $dkimDomain),
                'trust_note' => 'Header-claimed outcome; cryptographic signature requires DNS selector key check.',
            ],
            'dmarc' => [
                'verdict' => $dmarc ?? 'none',
                'trust_note' => 'Header-claimed outcome from receiving MTA Authentication-Results.',
            ],
        ];
    }

    private function extractAuthVerdict(string $text, string $mechanism): ?string
    {
        if (preg_match('/\b' . preg_quote($mechanism, '/') . '=([a-z]+)/i', $text, $m) === 1) {
            return strtolower($m[1]);
        }
        return null;
    }

    private function extractReceivedSpfVerdict(string $text): ?string
    {
        if (preg_match('/^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i', trim($text), $m) === 1) {
            return strtolower($m[1]);
        }
        return null;
    }

    private function isOrgDomainAligned(?string $fromDomain, ?string $otherDomain): ?bool
    {
        if ($fromDomain === null || $otherDomain === null) {
            return null;
        }
        if ($fromDomain === $otherDomain) {
            return true;
        }
        return str_ends_with($fromDomain, '.' . $otherDomain) || str_ends_with($otherDomain, '.' . $fromDomain);
    }

    /**
     * @param list<array<string, mixed>> $links
     * @param list<array<string, mixed>> $attachments
     * @param list<string> $errors
     */
    private function walkMimeEntity(
        string $contentTypeHeader,
        string $cte,
        string $body,
        int $depth,
        array &$links,
        array &$attachments,
        array &$errors,
        ?string $contentDisposition = null
    ): void {
        if ($depth > self::MAX_MIME_DEPTH) {
            $errors[] = 'MIME recursion depth limit (' . self::MAX_MIME_DEPTH . ') reached.';
            return;
        }

        $mimeType = strtolower(trim(explode(';', $contentTypeHeader)[0]));
        if (str_starts_with($mimeType, 'multipart/')) {
            if (preg_match('/boundary=(?:"([^"]+)"|([^\s;]+))/i', $contentTypeHeader, $bm) !== 1) {
                $errors[] = "Multipart entity missing boundary ({$mimeType}).";
                return;
            }
            $boundary = $bm[1] !== '' ? $bm[1] : ($bm[2] ?? '');
            $parts = explode('--' . $boundary, $body);
            // Skip preamble (index 0)
            for ($i = 1; $i < count($parts); $i++) {
                $part = $parts[$i];
                if (str_starts_with(ltrim($part), '--')) {
                    break;
                }
                $part = ltrim($part, "\r\n");
                $splitPos = strpos($part, "\n\n");
                if ($splitPos === false) {
                    continue;
                }
                $partHeaders = $this->parseHeaders(substr($part, 0, $splitPos));
                $partBody = rtrim(substr($part, $splitPos + 2), "\r\n");
                $partCt = $this->firstHeader($partHeaders, 'content-type') ?? 'text/plain';
                $partCte = $this->firstHeader($partHeaders, 'content-transfer-encoding') ?? '7bit';
                $partDisp = $this->firstHeader($partHeaders, 'content-disposition');
                $this->walkMimeEntity($partCt, $partCte, $partBody, $depth + 1, $links, $attachments, $errors, $partDisp);
            }
            return;
        }

        $decoded = $this->decodeTransferEncoding($body, $cte, $errors);
        $isAttachment = ($contentDisposition !== null && str_contains(strtolower($contentDisposition), 'attachment'))
            || (preg_match('/filename\*?=|name=/i', ($contentDisposition ?? '') . ';' . $contentTypeHeader) === 1 && !str_starts_with($mimeType, 'text/'));

        if ($isAttachment) {
            $filename = $this->extractFilename($contentDisposition, $contentTypeHeader) ?? 'unnamed_attachment.bin';
            $attachments[] = [
                'filename' => $filename,
                'mime_type' => $mimeType,
                'size_bytes' => strlen($decoded),
                'sha256' => hash('sha256', $decoded),
                'safe_status' => 'metadata_only_unexecuted',
            ];
            return;
        }

        if ($mimeType === 'text/plain') {
            $this->extractLinksFromPlainText($decoded, $links);
        } elseif ($mimeType === 'text/html') {
            $this->extractLinksFromHtml($decoded, $links);
        }
    }

    /** @param list<string> $errors */
    private function decodeTransferEncoding(string $body, string $cte, array &$errors): string
    {
        $enc = strtolower(trim($cte));
        if (strlen($body) > self::MAX_DECODED_BYTES * 2) {
            $body = substr($body, 0, self::MAX_DECODED_BYTES * 2);
            $errors[] = 'MIME part truncated to bounded decoding size limit.';
        }
        $decoded = match ($enc) {
            'base64' => base64_decode(preg_replace('/\s+/', '', $body) ?? '', true) ?: '',
            'quoted-printable' => quoted_printable_decode($body),
            default => $body,
        };
        if (strlen($decoded) > self::MAX_DECODED_BYTES) {
            $decoded = substr($decoded, 0, self::MAX_DECODED_BYTES);
            $errors[] = 'Decoded MIME body truncated at 2 MB safety cap.';
        }
        return $decoded;
    }

    private function extractFilename(?string $disp, string $ct): ?string
    {
        $combined = ($disp ?? '') . ';' . $ct;
        if (preg_match('/filename\*?=(?:"([^"]+)"|([^\s;]+))/i', $combined, $m) === 1) {
            $raw = $m[1] !== '' ? $m[1] : ($m[2] ?? '');
            return $this->decodeMimeHeader(trim($raw, "\"' "));
        }
        if (preg_match('/name=(?:"([^"]+)"|([^\s;]+))/i', $combined, $m) === 1) {
            $raw = $m[1] !== '' ? $m[1] : ($m[2] ?? '');
            return $this->decodeMimeHeader(trim($raw, "\"' "));
        }
        return null;
    }

    /** @param list<array<string, mixed>> $links */
    private function extractLinksFromPlainText(string $text, array &$links): void
    {
        if (preg_match_all('#https?://[^\s<>"\'\)]+#i', $text, $matches)) {
            foreach ($matches[0] as $url) {
                $cleanUrl = rtrim($url, '.,;!?');
                $links[] = $this->analyzeLink($cleanUrl, $cleanUrl, 'text/plain body');
            }
        }
    }

    /** @param list<array<string, mixed>> $links */
    private function extractLinksFromHtml(string $html, array &$links): void
    {
        $dom = new DOMDocument();
        $prev = libxml_use_internal_errors(true);
        $dom->loadHTML('<?xml encoding="utf-8" ?>' . $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);

        foreach ($dom->getElementsByTagName('a') as $anchor) {
            $href = trim($anchor->getAttribute('href'));
            if ($href === '' || !preg_match('#^https?://#i', $href)) {
                continue;
            }
            $anchorText = trim(preg_replace('/\s+/', ' ', $anchor->textContent) ?? '');
            $links[] = $this->analyzeLink($href, $anchorText !== '' ? $anchorText : $href, 'text/html anchor');
        }
    }

    /** @return array<string, mixed> */
    private function analyzeLink(string $url, string $anchorText, string $extractedFrom): array
    {
        $parts = parse_url($url);
        $host = is_array($parts) && isset($parts['host']) ? strtolower((string) $parts['host']) : null;
        $signals = [];

        if (is_array($parts) && (isset($parts['user']) || isset($parts['pass']))) {
            $signals[] = 'userinfo_in_url';
        }
        if ($host !== null && filter_var(trim($host, '[]'), FILTER_VALIDATE_IP) !== false) {
            $signals[] = 'ip_literal_host';
        }
        if ($host !== null && (str_contains($host, 'xn--') || preg_match('/[^\x20-\x7E]/', $host) === 1)) {
            $signals[] = 'idn_or_punycode_host';
        }
        if (preg_match('#^https?://([A-Za-z0-9.\-]+\.[A-Za-z]{2,})#i', $anchorText, $am) === 1 && $host !== null) {
            $textHost = strtolower($am[1]);
            if ($textHost !== $host) {
                $signals[] = 'anchor_text_domain_mismatch';
            }
        }

        return [
            'url' => $url,
            'anchor_text' => mb_substr($anchorText, 0, 300),
            'domain' => $host,
            'extracted_from' => $extractedFrom,
            'signals' => $signals,
        ];
    }

    /** @param list<array<string, mixed>> $links
     *  @return list<array<string, mixed>>
     */
    private function deduplicateLinks(array $links): array
    {
        $seen = [];
        $unique = [];
        foreach ($links as $l) {
            $key = $l['url'] . '|' . $l['extracted_from'];
            if (!isset($seen[$key])) {
                $seen[$key] = true;
                $unique[] = $l;
            }
        }
        return $unique;
    }

    /**
     * @param array<string, mixed> $from
     * @param array<string, mixed> $sender
     * @param array<string, mixed> $returnPath
     * @param array<string, mixed> $replyTo
     * @param array<string, mixed> $auth
     * @param list<array<string, mixed>> $hops
     * @param list<array<string, mixed>> $links
     * @param list<array<string, mixed>> $attachments
     * @return list<array<string, mixed>>
     */
    private function buildFindings(
        array $from,
        array $sender,
        array $returnPath,
        array $replyTo,
        array $auth,
        array $hops,
        array $links,
        array $attachments
    ): array {
        $findings = [];

        if ($from['domain'] !== null && $returnPath['domain'] !== null && $from['domain'] !== $returnPath['domain']) {
            $findings[] = [
                'code' => 'sender_return_path_mismatch',
                'severity' => 'medium',
                'title' => 'From domain differs from Return-Path domain',
                'explanation' => "From domain ({$from['domain']}) differs from Return-Path ({$returnPath['domain']}). This is a common indicator in spoofed mail, though legitimate mailing services can also differ.",
            ];
        }
        if ($from['domain'] !== null && $replyTo['domain'] !== null && $from['domain'] !== $replyTo['domain']) {
            $findings[] = [
                'code' => 'suspicious_reply_to',
                'severity' => 'medium',
                'title' => 'Reply-To points to a different domain than From',
                'explanation' => "Replies route to {$replyTo['domain']} instead of {$from['domain']}.",
            ];
        }
        if ($from['display_name'] !== null && preg_match('/([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})/', (string) $from['display_name'], $dm) === 1) {
            if (strtolower($dm[1]) !== strtolower((string) $from['email'])) {
                $findings[] = [
                    'code' => 'display_name_email_spoof',
                    'severity' => 'high',
                    'title' => 'Display name embeds a different email address',
                    'explanation' => "Display name contains '{$dm[1]}' while actual From address is '{$from['email']}'.",
                ];
            }
        }
        if ($from['has_non_ascii']) {
            $findings[] = [
                'code' => 'non_ascii_sender',
                'severity' => 'low',
                'title' => 'Non-ASCII characters in From header',
                'explanation' => 'Review display name and domain closely for homoglyph/lookalike characters.',
            ];
        }

        foreach (['spf', 'dkim', 'dmarc'] as $mech) {
            $v = $auth[$mech]['verdict'] ?? 'none';
            if (in_array($v, ['fail', 'softfail', 'permerror'], true)) {
                $findings[] = [
                    'code' => "auth_{$mech}_failure",
                    'severity' => $v === 'fail' ? 'high' : 'medium',
                    'title' => strtoupper($mech) . " header verdict reported '{$v}'",
                    'explanation' => "Authentication-Results reported {$mech}={$v}. Note: header claims should be verified against DNS policy; failure alone is not proof of phishing.",
                ];
            }
        }

        foreach ($hops as $hop) {
            if ($hop['clock_skew_warning']) {
                $findings[] = [
                    'code' => 'anomalous_received_chain',
                    'severity' => 'low',
                    'title' => "Timestamp anomaly in Received hop #{$hop['hop_index']}",
                    'explanation' => 'A Received hop timestamp appears out of chronological order relative to downstream relays (clock skew or forged header).',
                ];
                break;
            }
        }

        $obfuscatedCount = 0;
        foreach ($links as $l) {
            if ($l['signals'] !== []) {
                $obfuscatedCount++;
            }
        }
        if ($obfuscatedCount > 0) {
            $findings[] = [
                'code' => 'url_obfuscation_signals',
                'severity' => 'medium',
                'title' => "{$obfuscatedCount} extracted URL(s) show obfuscation or mismatch signals",
                'explanation' => 'One or more links contain anchor-text domain mismatches, IP-literal hosts, userinfo tricks, or IDN/punycode.',
            ];
        }

        if ($attachments !== []) {
            $findings[] = [
                'code' => 'attachment_present',
                'severity' => 'informational',
                'title' => count($attachments) . ' MIME attachment(s) inventoried',
                'explanation' => 'Attachments were hashed (SHA-256) and inventoried without execution or extraction to web paths.',
            ];
        }

        return $findings;
    }

    private function decodeMimeHeader(string $value): string
    {
        if (function_exists('mb_decode_mimeheader') && str_contains($value, '=?')) {
            $decoded = @mb_decode_mimeheader($value);
            if (is_string($decoded) && $decoded !== '') {
                return $decoded;
            }
        }
        return $value;
    }
}
