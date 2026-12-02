<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use DOMDocument;
use ThreatSuite\Modules\IOCVault\IocNormalizer;
use ThreatSuite\Modules\URLScope\UrlLexicalAnalyzer;

class URLExtractionService
{
    private const SHORTENERS = [
        'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
        'buff.ly', 'rebrand.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'lnkd.in',
    ];

    /**
     * Extract, normalize, decompose, and analyze URLs from plaintext, HTML, and obfuscated patterns without visiting them.
     *
     * @param list<array{part_index: int, mime_type: string, decoded_text: ?string}> $mimeParts
     * @return array{
     *   urls: list<array<string, mixed>>,
     *   findings: list<array<string, mixed>>
     * }
     */
    public function extractAndAnalyze(?string $plainBody, ?string $htmlBody, array $mimeParts = []): array
    {
        $rawCandidates = [];

        if ($plainBody !== null && trim($plainBody) !== '') {
            $this->collectFromPlain($plainBody, 'text/plain body', $rawCandidates);
        }
        if ($htmlBody !== null && trim($htmlBody) !== '') {
            $this->collectFromHtml($htmlBody, 'text/html', $rawCandidates);
        }

        // Also inspect inline text attachments or nested message/rfc822 parts for embedded links
        foreach ($mimeParts as $part) {
            $mt = strtolower((string) ($part['mime_type'] ?? ''));
            $txt = (string) ($part['decoded_text'] ?? '');
            if ($txt !== '' && $mt === 'message/rfc822') {
                $this->collectFromPlain($txt, 'nested message/rfc822', $rawCandidates);
            }
        }

        $seen = [];
        $urls = [];
        $findings = [];
        $flaggedCount = 0;

        foreach ($rawCandidates as $cand) {
            $orig = $cand['url'];
            $defanged = IocNormalizer::defang($orig);
            try {
                $lex = UrlLexicalAnalyzer::analyze($defanged);
            } catch (\Throwable) {
                continue;
            }

            $key = $lex['normalized_url'] . '|' . $cand['source'];
            if (isset($seen[$key])) {
                continue;
            }
            $seen[$key] = true;

            $host = (string) $lex['host'];
            [$subdomain, $domain, $tld] = $this->splitDomainParts($host);
            $signals = array_column($lex['signals'], 'code');
            $domainMismatch = false;

            if ($cand['anchor_text'] !== '' && preg_match('#(?:https?://|hxxps?://)?([A-Za-z0-9.\-]+\.[A-Za-z]{2,})#i', $cand['anchor_text'], $am) === 1) {
                $textHost = strtolower($am[1]);
                if ($textHost !== $host && !str_ends_with($host, '.' . $textHost) && !str_ends_with($textHost, '.' . $host)) {
                    $signals[] = 'anchor_text_domain_mismatch';
                    $domainMismatch = true;
                }
            }
            if ($orig !== $defanged) {
                $signals[] = 'obfuscated_or_defanged';
            }
            $isIp = filter_var(trim($host, '[]'), FILTER_VALIDATE_IP) !== false;
            $isShortener = in_array($host, self::SHORTENERS, true) || ($domain !== null && in_array($domain, self::SHORTENERS, true));
            $signals = array_values(array_unique($signals));

            $parsedParts = $lex['parsed_parts'] ?? [];
            $urls[] = [
                'extracted_from' => $cand['source'],
                'anchor_text' => $cand['anchor_text'] !== '' ? mb_substr($cand['anchor_text'], 0, 500) : null,
                'original_url' => $orig,
                'redacted_url' => $lex['redacted_url'],
                'normalized_url' => $lex['normalized_url'],
                'scheme' => $lex['scheme'],
                'host' => $host,
                'subdomain' => $subdomain,
                'domain' => $domain ?? $host,
                'tld' => $tld,
                'port' => $lex['port'],
                'path_str' => $lex['path'],
                'query_str' => $parsedParts['query'] ?? null,
                'fragment_str' => $parsedParts['fragment'] ?? null,
                'punycode_host' => $lex['punycode_host'],
                'is_ip_literal' => $isIp,
                'is_shortener' => $isShortener,
                'domain_mismatch' => $domainMismatch,
                'signals' => $signals,
            ];

            if ($signals !== []) {
                $flaggedCount++;
            }
        }

        if ($flaggedCount > 0) {
            $findings[] = [
                'category' => 'url',
                'code' => 'url_obfuscation_or_lure_signals',
                'title' => "{$flaggedCount} extracted URL(s) exhibit phishing, obfuscation, or destination-mismatch signals",
                'observed_value' => (string) $flaggedCount . ' URL(s)',
                'normalized_value' => (string) $flaggedCount,
                'source_location' => 'message_urls',
                'technical_result' => "{$flaggedCount} flagged URLs",
                'severity' => 'medium',
                'confidence' => 75,
                'evidence_ref' => 'message_urls',
                'explanation' => 'URLs contain anchor-text domain mismatches, IP-literal hosts, credential-harvesting paths, URL shorteners, userinfo tricks, or IDN/punycode patterns.',
                'risk_points' => min(25, $flaggedCount * 10),
                'analyzer_version' => EmailParserService::VERSION,
            ];
        }

        return ['urls' => $urls, 'findings' => $findings];
    }

    /** @param list<array{url: string, anchor_text: string, source: string}> $out */
    private function collectFromPlain(string $text, string $source, array &$out): void
    {
        if (preg_match_all('#(?:https?|hxxps?)://[^\s<>"\'\)]+#i', $text, $matches)) {
            foreach ($matches[0] as $rawUrl) {
                $clean = rtrim($rawUrl, '.,;!?)');
                $out[] = ['url' => $clean, 'anchor_text' => '', 'source' => $source];
            }
        }
    }

    /** @param list<array{url: string, anchor_text: string, source: string}> $out */
    private function collectFromHtml(string $html, string $sourcePrefix, array &$out): void
    {
        $dom = new DOMDocument();
        $prev = libxml_use_internal_errors(true);
        $dom->loadHTML('<?xml encoding="utf-8" ?>' . $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);

        foreach ($dom->getElementsByTagName('a') as $anchor) {
            $href = trim($anchor->getAttribute('href'));
            if ($href !== '' && preg_match('#^(?:https?|hxxps?)://#i', $href) === 1) {
                $text = trim(preg_replace('/\s+/', ' ', $anchor->textContent) ?? '');
                $out[] = ['url' => $href, 'anchor_text' => $text, 'source' => $sourcePrefix . ' anchor'];
            }
        }
        foreach ($dom->getElementsByTagName('area') as $area) {
            $href = trim($area->getAttribute('href'));
            if ($href !== '' && preg_match('#^(?:https?|hxxps?)://#i', $href) === 1) {
                $out[] = ['url' => $href, 'anchor_text' => trim($area->getAttribute('alt')), 'source' => $sourcePrefix . ' area'];
            }
        }
        foreach ($dom->getElementsByTagName('img') as $img) {
            $src = trim($img->getAttribute('src'));
            if ($src !== '' && preg_match('#^(?:https?|hxxps?)://#i', $src) === 1) {
                $out[] = ['url' => $src, 'anchor_text' => trim($img->getAttribute('alt')), 'source' => $sourcePrefix . ' img'];
            }
        }
        foreach ($dom->getElementsByTagName('form') as $form) {
            $action = trim($form->getAttribute('action'));
            if ($action !== '' && preg_match('#^(?:https?|hxxps?)://#i', $action) === 1) {
                $out[] = ['url' => $action, 'anchor_text' => '[form action]', 'source' => $sourcePrefix . ' form'];
            }
        }
    }

    /** @return array{0: ?string, 1: ?string, 2: ?string} */
    private function splitDomainParts(string $host): array
    {
        $trimmed = trim($host, '[]');
        if (filter_var($trimmed, FILTER_VALIDATE_IP) !== false) {
            return [null, null, null];
        }
        $labels = array_values(array_filter(explode('.', $trimmed)));
        $count = count($labels);
        if ($count < 2) {
            return [null, $trimmed, null];
        }
        $tld = $labels[$count - 1];
        $domain = $labels[$count - 2] . '.' . $tld;
        $sub = $count > 2 ? implode('.', array_slice($labels, 0, $count - 2)) : null;
        return [$sub, $domain, $tld];
    }
}
