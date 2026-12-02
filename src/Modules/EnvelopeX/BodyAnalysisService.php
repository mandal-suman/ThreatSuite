<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\EnvelopeX;

use DOMDocument;
use DOMElement;
use DOMNode;

class BodyAnalysisService
{
    /**
     * Inspect plaintext and HTML bodies safely, sanitize HTML for sandboxed iframe delivery,
     * block active content and external image auto-loads, and report suspicious structures.
     *
     * @return array{
     *   plain_text: string,
     *   plain_line_count: int,
     *   sanitized_html_fragment: string,
     *   blocked_external_images: list<string>,
     *   hidden_elements_count: int,
     *   form_count: int,
     *   script_tags_removed: int,
     *   findings: list<array<string, mixed>>
     * }
     */
    public function analyze(?string $plainBody, ?string $htmlBody): array
    {
        $plain = $plainBody ?? '';
        $plainLines = $plain === '' ? 0 : (substr_count(str_replace("\r\n", "\n", $plain), "\n") + 1);

        $findings = [];
        $blockedImages = [];
        $hiddenCount = 0;
        $formCount = 0;
        $scriptRemoved = 0;
        $sanitizedHtml = '';

        if ($htmlBody !== null && trim($htmlBody) !== '') {
            $dom = new DOMDocument();
            $prev = libxml_use_internal_errors(true);
            $dom->loadHTML('<?xml encoding="utf-8" ?><div id="ts-root">' . $htmlBody . '</div>', LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
            libxml_clear_errors();
            libxml_use_internal_errors($prev);

            $this->sanitizeNodeTree($dom, $blockedImages, $hiddenCount, $formCount, $scriptRemoved);

            $root = $dom->getElementById('ts-root');
            if ($root !== null) {
                $inner = '';
                foreach ($root->childNodes as $child) {
                    $inner .= $dom->saveHTML($child) ?: '';
                }
                $sanitizedHtml = $inner;
            }
        }

        if ($scriptRemoved > 0) {
            $findings[] = $this->bodyFinding(
                'body_active_scripts_present',
                "{$scriptRemoved} active script or embedded executable element(s) stripped",
                (string) $scriptRemoved,
                'text/html body',
                'HTML body contained <script>, <iframe>, <object>, <embed>, or inline JavaScript event handlers (stripped in preview).',
                'high',
                22
            );
        }
        if ($formCount > 0) {
            $findings[] = $this->bodyFinding(
                'body_embedded_form',
                "{$formCount} HTML <form> element(s) detected in email body",
                (string) $formCount,
                'text/html body',
                'Embedded HTML forms inside email bodies are commonly used for inline credential harvesting.',
                'high',
                18
            );
        }
        if ($hiddenCount > 0) {
            $findings[] = $this->bodyFinding(
                'body_hidden_elements',
                "{$hiddenCount} hidden HTML element(s) detected (display:none / visibility:hidden / font-size:0)",
                (string) $hiddenCount,
                'text/html body',
                'Hidden elements can conceal text designed to evade Bayesian/content spam scanners or spoof preview snippets.',
                'medium',
                10
            );
        }
        if ($blockedImages !== []) {
            $findings[] = $this->bodyFinding(
                'body_external_images_blocked',
                count($blockedImages) . ' remote image / tracking pixel URL(s) detected & blocked',
                (string) count($blockedImages),
                'text/html body',
                'External image requests are suppressed by default to prevent tracking beacon calls or IP leaks.',
                'informational',
                2
            );
        }

        return [
            'plain_text' => $plain,
            'plain_line_count' => $plainLines,
            'sanitized_html_fragment' => $sanitizedHtml,
            'blocked_external_images' => array_values(array_unique($blockedImages)),
            'hidden_elements_count' => $hiddenCount,
            'form_count' => $formCount,
            'script_tags_removed' => $scriptRemoved,
            'findings' => $findings,
        ];
    }

    /** Build standalone sandbox HTML response isolated from parent ThreatSuite JS/cookies. */
    public function wrapSandboxedHtmlDocument(string $sanitizedFragment): string
    {
        return '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">'
            . '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:;">'
            . '<style>'
            . 'body{font-family:system-ui,-apple-system,sans-serif;font-size:14px;line-height:1.5;color:#1f2937;background:#ffffff;margin:16px;word-break:break-word;}'
            . 'a{color:#006BB4;text-decoration:underline;pointer-events:none;cursor:not-allowed;}'
            . 'a::after{content:" [" attr(href) "]";font-family:monospace;font-size:11px;color:#b91c1c;}'
            . '.ts-blocked-img{display:inline-block;padding:4px 8px;border:1px dashed #9ca3af;background:#f3f4f6;color:#374151;font-family:monospace;font-size:11px;border-radius:3px;}'
            . 'img{max-width:100%;height:auto;}'
            . '</style></head><body>'
            . ($sanitizedFragment !== '' ? $sanitizedFragment : '<p><em>No renderable HTML body part present.</em></p>')
            . '</body></html>';
    }

    /**
     * @param list<string> $blockedImages
     */
    private function sanitizeNodeTree(
        DOMNode $node,
        array &$blockedImages,
        int &$hiddenCount,
        int &$formCount,
        int &$scriptRemoved
    ): void {
        if (!$node->hasChildNodes()) {
            return;
        }

        $children = [];
        foreach ($node->childNodes as $c) {
            $children[] = $c;
        }

        foreach ($children as $child) {
            if (!$child instanceof DOMElement) {
                continue;
            }
            $tag = strtolower($child->tagName);

            if (in_array($tag, ['script', 'iframe', 'object', 'embed', 'applet', 'link', 'meta', 'base', 'svg'], true)) {
                $scriptRemoved++;
                $node->removeChild($child);
                continue;
            }
            if ($tag === 'form') {
                $formCount++;
            }
            if (in_array($tag, ['form', 'input', 'button', 'select', 'textarea'], true)) {
                $wrapper = $node->ownerDocument?->createElement('div');
                if ($wrapper !== null) {
                    $wrapper->setAttribute('data-ts-disabled-form', $tag);
                    while ($child->firstChild !== null) {
                        $wrapper->appendChild($child->firstChild);
                    }
                    $node->replaceChild($wrapper, $child);
                    $this->sanitizeNodeTree($wrapper, $blockedImages, $hiddenCount, $formCount, $scriptRemoved);
                    continue;
                }
            }

            // Inspect & strip unsafe attributes
            if ($child->hasAttributes()) {
                $attrNames = [];
                foreach ($child->attributes as $attr) {
                    $attrNames[] = $attr->name;
                }
                foreach ($attrNames as $attrName) {
                    $lowerAttr = strtolower($attrName);
                    $attrVal = trim($child->getAttribute($attrName));

                    if (str_starts_with($lowerAttr, 'on')) {
                        $scriptRemoved++;
                        $child->removeAttribute($attrName);
                        continue;
                    }

                    if ($lowerAttr === 'style') {
                        if (preg_match('/display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px|pt|em)?/i', $attrVal) === 1) {
                            $hiddenCount++;
                        }
                        if (preg_match('/expression\s*\(|javascript:|url\s*\(/i', $attrVal) === 1) {
                            $child->removeAttribute('style');
                        }
                    }

                    if (in_array($lowerAttr, ['href', 'src', 'action', 'formaction', 'xlink:href'], true)) {
                        if (preg_match('/^\s*(javascript|vbscript|data\s*:\s*text\/html):/i', $attrVal) === 1) {
                            $scriptRemoved++;
                            $child->setAttribute($attrName, '#blocked-unsafe-uri');
                            continue;
                        }
                    }
                }
            }

            // Block remote images by default and expose destination safely
            if ($tag === 'img') {
                $src = trim($child->getAttribute('src'));
                if ($src !== '' && preg_match('#^https?://#i', $src) === 1) {
                    $blockedImages[] = $src;
                    $badge = $node->ownerDocument?->createElement('span', '[External Image Blocked: ' . mb_substr($src, 0, 120) . ']');
                    if ($badge !== null) {
                        $badge->setAttribute('class', 'ts-blocked-img');
                        $node->replaceChild($badge, $child);
                        continue;
                    }
                }
            }

            $this->sanitizeNodeTree($child, $blockedImages, $hiddenCount, $formCount, $scriptRemoved);
        }
    }

    /** @return array<string, mixed> */
    private function bodyFinding(string $code, string $title, string $observed, string $location, string $explanation, string $severity, int $points): array
    {
        return [
            'category' => 'body_html',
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
