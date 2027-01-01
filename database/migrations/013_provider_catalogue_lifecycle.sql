-- 013: External Provider Catalogue Lifecycle, Licensing, Quota Separation & Historical Enrichment Support

-- Add lifecycle, access/licensing, attribution, quota separation, and health columns to external_providers
ALTER TABLE external_providers
    ADD COLUMN category VARCHAR(64) NOT NULL DEFAULT 'threat_intelligence' AFTER display_name,
    ADD COLUMN access_model ENUM('public_no_key', 'free_api_key', 'paid_key') NOT NULL DEFAULT 'free_api_key' AFTER requires_api_key,
    ADD COLUMN commercial_status ENUM('allowed', 'allowed_with_attribution', 'conditional_review', 'non_commercial_only', 'paid_license_required') NOT NULL DEFAULT 'conditional_review' AFTER terms_profile,
    ADD COLUMN lifecycle_state ENUM('active', 'conditional', 'deprecated') NOT NULL DEFAULT 'active' AFTER commercial_status,
    ADD COLUMN attribution_required TINYINT(1) NOT NULL DEFAULT 0 AFTER lifecycle_state,
    ADD COLUMN attribution_text VARCHAR(500) NULL AFTER attribution_required,
    ADD COLUMN terms_url VARCHAR(500) NULL AFTER attribution_text,
    ADD COLUMN documentation_url VARCHAR(500) NULL AFTER terms_url,
    ADD COLUMN terms_reviewed_at DATETIME NULL AFTER documentation_url,
    ADD COLUMN terms_reviewed_by BIGINT UNSIGNED NULL AFTER terms_reviewed_at,
    ADD COLUMN negative_cache_ttl_seconds INT UNSIGNED NOT NULL DEFAULT 3600 AFTER cache_ttl_seconds,
    ADD COLUMN vendor_quota_limit INT UNSIGNED NULL AFTER daily_quota_limit,
    ADD COLUMN internal_quota_limit INT UNSIGNED NOT NULL DEFAULT 100 AFTER vendor_quota_limit,
    ADD COLUMN observed_quota_limit INT UNSIGNED NULL AFTER internal_quota_limit,
    ADD COLUMN observed_quota_remaining INT UNSIGNED NULL AFTER observed_quota_limit,
    ADD COLUMN observed_quota_reset_at DATETIME NULL AFTER observed_quota_remaining,
    ADD COLUMN adapter_version VARCHAR(32) NOT NULL DEFAULT '2.0.0' AFTER observed_quota_reset_at,
    ADD COLUMN last_health_status ENUM('healthy', 'degraded', 'unhealthy', 'not_checked') NOT NULL DEFAULT 'not_checked' AFTER last_error_class,
    ADD COLUMN last_health_at DATETIME NULL AFTER last_health_status;

-- Preserve internal_quota_limit from legacy daily_quota_limit
UPDATE external_providers SET internal_quota_limit = daily_quota_limit WHERE internal_quota_limit = 100 AND daily_quota_limit <> 100;

-- Expand external_enrichments status enum and add lifecycle/provenance columns
ALTER TABLE external_enrichments
    MODIFY COLUMN status ENUM(
        'success', 'no_match', 'match', 'not_found', 'unsupported',
        'blocked_sensitive', 'disabled', 'partial', 'rate_limited',
        'timeout', 'unavailable', 'auth_error', 'invalid_response', 'error'
    ) NOT NULL,
    ADD COLUMN adapter_version VARCHAR(32) NOT NULL DEFAULT '2.0.0' AFTER provider_key,
    ADD COLUMN attribution_text VARCHAR(500) NULL AFTER terms_profile,
    ADD COLUMN terms_url VARCHAR(500) NULL AFTER attribution_text,
    ADD COLUMN is_historical TINYINT(1) NOT NULL DEFAULT 0 AFTER terms_url,
    ADD COLUMN confirmation_required TINYINT(1) NOT NULL DEFAULT 1 AFTER is_historical,
    ADD COLUMN confirmed_by BIGINT UNSIGNED NULL AFTER confirmation_required,
    ADD COLUMN cache_key CHAR(64) NULL AFTER confirmed_by,
    ADD INDEX idx_enrich_org_cache (organization_id, cache_key, is_historical, expires_at);

-- Deprecate free/community providers whose terms restrict commercial product use.
-- Historical records and audit trails are preserved; cached rows are marked historical so they are never served as fresh.
UPDATE external_providers
SET enabled = 0,
    lifecycle_state = 'deprecated',
    commercial_status = 'non_commercial_only',
    terms_profile = 'deprecated_non_commercial',
    updated_at = UTC_TIMESTAMP()
WHERE provider_key IN ('abuseipdb', 'urlhaus', 'threatfox', 'malwarebazaar');

UPDATE external_enrichments
SET is_historical = 1,
    expires_at = UTC_TIMESTAMP()
WHERE provider_key IN ('abuseipdb', 'urlhaus', 'threatfox', 'malwarebazaar')
  AND is_historical = 0;

-- Mark PhishTank as conditional pending Cisco EULA review; disable by default.
UPDATE external_providers
SET enabled = 0,
    lifecycle_state = 'conditional',
    commercial_status = 'conditional_review',
    access_model = 'free_api_key',
    updated_at = UTC_TIMESTAMP()
WHERE provider_key = 'phishtank';

-- Update IPinfo Lite commercial status & CC BY-SA 4.0 attribution metadata (retain only if configured).
UPDATE external_providers
SET access_model = 'free_api_key',
    commercial_status = 'allowed_with_attribution',
    lifecycle_state = 'active',
    attribution_required = 1,
    attribution_text = 'IP address data powered by IPinfo Lite (CC BY-SA 4.0).',
    terms_url = 'https://ipinfo.io/lite',
    documentation_url = 'https://ipinfo.io/developers/lite-api',
    terms_profile = 'cc_by_sa_4_0_with_attribution',
    vendor_quota_limit = NULL,
    updated_at = UTC_TIMESTAMP()
WHERE provider_key = 'ipinfo_lite';

-- Update DoH resolvers metadata.
UPDATE external_providers
SET access_model = 'public_no_key',
    commercial_status = 'allowed',
    lifecycle_state = 'active',
    category = 'dns_resolver',
    terms_url = 'https://developers.google.com/speed/public-dns/docs/doh/json',
    documentation_url = 'https://developers.google.com/speed/public-dns/docs/doh/json',
    updated_at = UTC_TIMESTAMP()
WHERE provider_key = 'google_doh';

UPDATE external_providers
SET access_model = 'public_no_key',
    commercial_status = 'allowed',
    lifecycle_state = 'active',
    category = 'dns_resolver',
    terms_url = 'https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/',
    documentation_url = 'https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/',
    updated_at = UTC_TIMESTAMP()
WHERE provider_key = 'cloudflare_doh';

-- Persistent cross-process rate-limit sliding window buckets (e.g., NVD 5 req / 30s, RDAP 1 req / 1s / host)
CREATE TABLE IF NOT EXISTS provider_rate_buckets (
    bucket_key VARCHAR(191) NOT NULL PRIMARY KEY,
    window_start_ms BIGINT UNSIGNED NOT NULL,
    window_count INT UNSIGNED NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
