<?php

declare(strict_types=1);

namespace ThreatSuite\Modules\Providers;

final class ProviderRegistry
{
    /** @return array<string, array<string, mixed>> */
    public static function definitions(): array
    {
        return [
            'google_doh' => [
                'provider_key' => 'google_doh',
                'display_name' => 'Google Public DNS (DoH JSON)',
                'requires_api_key' => false,
                'supported_types' => ['domain'],
                'capabilities' => ['dns_resolve'],
                'terms_profile' => 'public_protocol',
                'terms_label' => 'Public protocol — queries leave local resolver',
                'visibility_default' => 'public_resolver_query',
                'default_cache_ttl' => 300,
                'default_daily_quota' => 1000,
                'docs_url' => 'https://developers.google.com/speed/public-dns/docs/doh/json',
            ],
            'cloudflare_doh' => [
                'provider_key' => 'cloudflare_doh',
                'display_name' => 'Cloudflare 1.1.1.1 (DoH JSON)',
                'requires_api_key' => false,
                'supported_types' => ['domain'],
                'capabilities' => ['dns_resolve'],
                'terms_profile' => 'public_protocol',
                'terms_label' => 'Public protocol — queries leave local resolver',
                'visibility_default' => 'public_resolver_query',
                'default_cache_ttl' => 300,
                'default_daily_quota' => 1000,
                'docs_url' => 'https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/',
            ],
            'abuseipdb' => [
                'provider_key' => 'abuseipdb',
                'display_name' => 'AbuseIPDB (API v2)',
                'requires_api_key' => true,
                'supported_types' => ['ipv4', 'ipv6'],
                'capabilities' => ['lookup'],
                'terms_profile' => 'commercial_review_required',
                'terms_label' => 'Free Individual tier — confirm terms for commercial use',
                'visibility_default' => 'private_api_query',
                'default_cache_ttl' => 3600,
                'default_daily_quota' => 1000,
                'docs_url' => 'https://docs.abuseipdb.com/',
            ],
            'phishtank' => [
                'provider_key' => 'phishtank',
                'display_name' => 'PhishTank URL Check',
                'requires_api_key' => true,
                'supported_types' => ['url'],
                'capabilities' => ['lookup'],
                'terms_profile' => 'commercial_use_stated',
                'terms_label' => 'Commercial & non-commercial API use stated in FAQ; hourly quota',
                'visibility_default' => 'submitted_url_lookup',
                'default_cache_ttl' => 1800,
                'default_daily_quota' => 500,
                'docs_url' => 'https://phishtank.org/api_info.php',
            ],
            'ipinfo_lite' => [
                'provider_key' => 'ipinfo_lite',
                'display_name' => 'IPinfo Lite (Country & Basic ASN)',
                'requires_api_key' => true,
                'supported_types' => ['ipv4', 'ipv6'],
                'capabilities' => ['lookup'],
                'terms_profile' => 'commercial_review_required',
                'terms_label' => 'Authenticated IPinfo Lite plan — confirm commercial terms',
                'visibility_default' => 'private_api_query',
                'default_cache_ttl' => 86400,
                'default_daily_quota' => 2000,
                'docs_url' => 'https://ipinfo.io/lite',
            ],
            'urlhaus' => [
                'provider_key' => 'urlhaus',
                'display_name' => 'URLhaus (abuse.ch Community API)',
                'requires_api_key' => true,
                'supported_types' => ['url', 'domain', 'ipv4', 'ipv6'],
                'capabilities' => ['lookup'],
                'terms_profile' => 'noncommercial_review_required',
                'terms_label' => 'abuse.ch Auth-Key; free for non-profit fair-use — confirm commercial terms',
                'visibility_default' => 'submitted_indicator_lookup',
                'default_cache_ttl' => 1800,
                'default_daily_quota' => 500,
                'docs_url' => 'https://urlhaus.abuse.ch/api/',
            ],
            'threatfox' => [
                'provider_key' => 'threatfox',
                'display_name' => 'ThreatFox (abuse.ch IOC API)',
                'requires_api_key' => true,
                'supported_types' => ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha256'],
                'capabilities' => ['lookup'],
                'terms_profile' => 'noncommercial_review_required',
                'terms_label' => 'abuse.ch Auth-Key; 6-month active IOC window — confirm commercial terms',
                'visibility_default' => 'private_api_query',
                'default_cache_ttl' => 3600,
                'default_daily_quota' => 500,
                'docs_url' => 'https://threatfox.abuse.ch/api/',
            ],
            'malwarebazaar' => [
                'provider_key' => 'malwarebazaar',
                'display_name' => 'MalwareBazaar (Hash Metadata Only)',
                'requires_api_key' => true,
                'supported_types' => ['sha256', 'sha1', 'md5'],
                'capabilities' => ['lookup'],
                'terms_profile' => 'noncommercial_review_required',
                'terms_label' => 'Hash-only get_info lookup; never uploads attachments automatically',
                'visibility_default' => 'hash_only_query',
                'default_cache_ttl' => 86400,
                'default_daily_quota' => 500,
                'docs_url' => 'https://bazaar.abuse.ch/api/',
            ],
        ];
    }
}
