<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\URLScope;

/**
 * Versioned offline Public Suffix helper for registrable-domain (eTLD+1) extraction.
 * Handles common multi-label public suffixes (e.g. .co.uk, .org.uk, .com.au, .co.in, .co.jp, .gov.uk)
 * without requiring outbound network fetches.
 */
final class PublicSuffixHelper
{
    public const LIST_VERSION = '2027-01-subset';

    /** @var list<string> Multi-label public suffixes */
    private const MULTI_LABEL_SUFFIXES = [
        'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'net.uk',
        'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
        'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'edu.in',
        'co.jp', 'ne.jp', 'or.jp', 'go.jp', 'ac.jp',
        'co.nz', 'org.nz', 'govt.nz', 'ac.nz',
        'com.br', 'org.br', 'net.br', 'gov.br',
        'co.za', 'org.za', 'gov.za',
        'com.cn', 'net.cn', 'org.cn', 'gov.cn',
        'com.sg', 'org.sg', 'gov.sg',
        'com.mx', 'org.mx', 'gob.mx',
        'eu.org', 'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app',
    ];

    /**
     * Split a hostname into public suffix, registrable domain (eTLD+1), and subdomain.
     *
     * @return array{host: string, public_suffix: ?string, registrable_domain: ?string, subdomain: ?string, list_version: string}
     */
    public static function parse(string $host): array
    {
        $h = rtrim(strtolower(trim($host, " \t\n\r[]")), '.');
        if ($h === '' || filter_var($h, FILTER_VALIDATE_IP) !== false || !str_contains($h, '.')) {
            return ['host' => $h, 'public_suffix' => null, 'registrable_domain' => null, 'subdomain' => null, 'list_version' => self::LIST_VERSION];
        }

        $labels = explode('.', $h);
        $count = count($labels);
        $suffixLabels = 1;

        if ($count >= 3) {
            $lastTwo = $labels[$count - 2] . '.' . $labels[$count - 1];
            if (in_array($lastTwo, self::MULTI_LABEL_SUFFIXES, true)) {
                $suffixLabels = 2;
            }
        }

        $publicSuffix = implode('.', array_slice($labels, -$suffixLabels));
        if ($count <= $suffixLabels) {
            return ['host' => $h, 'public_suffix' => $publicSuffix, 'registrable_domain' => $h, 'subdomain' => null, 'list_version' => self::LIST_VERSION];
        }

        $registrable = implode('.', array_slice($labels, -($suffixLabels + 1)));
        $subCount = $count - ($suffixLabels + 1);
        $subdomain = $subCount > 0 ? implode('.', array_slice($labels, 0, $subCount)) : null;

        return [
            'host' => $h,
            'public_suffix' => $publicSuffix,
            'registrable_domain' => $registrable,
            'subdomain' => $subdomain,
            'list_version' => self::LIST_VERSION,
        ];
    }
}
