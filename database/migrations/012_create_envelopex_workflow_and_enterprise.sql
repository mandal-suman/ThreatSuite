-- 012: EnvelopeX findings, flagging, verdicts, workflow, reporting & enterprise integrations

CREATE TABLE IF NOT EXISTS email_findings (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    finding_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    submission_id BIGINT UNSIGNED NOT NULL,
    artifact_id BIGINT UNSIGNED NULL,
    category ENUM('identity', 'smtp_trace', 'x_header', 'authentication', 'body_html', 'url', 'attachment', 'reputation') NOT NULL,
    code VARCHAR(64) NOT NULL,
    title VARCHAR(255) NOT NULL,
    observed_value VARCHAR(500) NULL,
    normalized_value VARCHAR(500) NULL,
    source_location VARCHAR(128) NOT NULL,
    technical_result VARCHAR(255) NOT NULL,
    severity ENUM('informational', 'low', 'medium', 'high', 'critical') NOT NULL,
    confidence TINYINT UNSIGNED NULL,
    evidence_ref VARCHAR(255) NULL,
    explanation TEXT NOT NULL,
    risk_points SMALLINT NOT NULL DEFAULT 0,
    analyzer_version VARCHAR(32) NOT NULL DEFAULT '2.0.0',
    created_at DATETIME NOT NULL,
    INDEX idx_ex_find_sub (organization_id, submission_id, severity),
    CONSTRAINT fk_ex_find_sub_org FOREIGN KEY (submission_id, organization_id) REFERENCES email_submissions (id, organization_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_flagged_artifacts (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    flag_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    submission_id BIGINT UNSIGNED NOT NULL,
    case_id BIGINT UNSIGNED NOT NULL,
    indicator_type VARCHAR(32) NOT NULL,
    indicator_value VARCHAR(1024) NOT NULL,
    normalized_value VARCHAR(768) NOT NULL,
    reason VARCHAR(500) NOT NULL,
    evidence_ref VARCHAR(255) NULL,
    severity ENUM('informational', 'low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
    confidence TINYINT UNSIGNED NOT NULL DEFAULT 75,
    flagged_by BIGINT UNSIGNED NULL,
    flagged_at DATETIME NOT NULL,
    UNIQUE KEY uq_ex_flag_sub_val (organization_id, submission_id, indicator_type, normalized_value(191)),
    CONSTRAINT fk_ex_flag_sub_org FOREIGN KEY (submission_id, organization_id) REFERENCES email_submissions (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_ex_flag_actor FOREIGN KEY (flagged_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_verdicts (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    verdict_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    submission_id BIGINT UNSIGNED NOT NULL,
    previous_verdict VARCHAR(32) NULL,
    new_verdict ENUM('unknown', 'malicious', 'suspicious', 'benign', 'spam') NOT NULL,
    previous_classification VARCHAR(64) NULL,
    new_classification VARCHAR(64) NULL,
    severity ENUM('informational', 'low', 'medium', 'high', 'critical') NOT NULL,
    resolution_status ENUM('open', 'in_review', 'resolved', 'reopened') NOT NULL,
    rationale TEXT NOT NULL,
    actor_user_id BIGINT UNSIGNED NULL,
    changed_at DATETIME NOT NULL,
    INDEX idx_ex_verdict_sub (organization_id, submission_id, changed_at),
    CONSTRAINT fk_ex_verdict_sub_org FOREIGN KEY (submission_id, organization_id) REFERENCES email_submissions (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_ex_verdict_actor FOREIGN KEY (actor_user_id) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_notes (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    submission_id BIGINT UNSIGNED NOT NULL,
    author_user_id BIGINT UNSIGNED NULL,
    visibility ENUM('internal', 'report_visible') NOT NULL DEFAULT 'internal',
    body TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    INDEX idx_ex_notes_sub (organization_id, submission_id, created_at),
    CONSTRAINT fk_ex_notes_sub_org FOREIGN KEY (submission_id, organization_id) REFERENCES email_submissions (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_ex_notes_author FOREIGN KEY (author_user_id) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_tags (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    submission_id BIGINT UNSIGNED NOT NULL,
    tag VARCHAR(64) NOT NULL,
    added_by BIGINT UNSIGNED NULL,
    added_at DATETIME NOT NULL,
    UNIQUE KEY uq_ex_tag_sub (organization_id, submission_id, tag),
    CONSTRAINT fk_ex_tag_sub_org FOREIGN KEY (submission_id, organization_id) REFERENCES email_submissions (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_ex_tag_actor FOREIGN KEY (added_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_enrichment_results (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    submission_id BIGINT UNSIGNED NOT NULL,
    indicator_type VARCHAR(32) NOT NULL,
    normalized_value VARCHAR(768) NOT NULL,
    source_location VARCHAR(64) NOT NULL,
    provider_key VARCHAR(64) NOT NULL,
    status ENUM('success', 'no_match', 'partial', 'rate_limited', 'timeout', 'error', 'blocked') NOT NULL,
    summary_text VARCHAR(500) NOT NULL,
    confidence TINYINT UNSIGNED NULL,
    severity VARCHAR(32) NULL,
    external_enrichment_id BIGINT UNSIGNED NULL,
    raw_metadata_json JSON NULL,
    queried_at DATETIME NOT NULL,
    INDEX idx_ex_enrich_sub (organization_id, submission_id, queried_at),
    CONSTRAINT fk_ex_enrich_sub_org FOREIGN KEY (submission_id, organization_id) REFERENCES email_submissions (id, organization_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_trusted_relays (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    label VARCHAR(120) NOT NULL,
    match_type ENUM('ip_cidr', 'hostname_suffix') NOT NULL,
    match_pattern VARCHAR(255) NOT NULL,
    notes VARCHAR(255) NULL,
    created_by BIGINT UNSIGNED NULL,
    created_at DATETIME NOT NULL,
    UNIQUE KEY uq_ex_relay_org_pat (organization_id, match_type, match_pattern),
    CONSTRAINT fk_ex_relay_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_ex_relay_actor FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_classification_taxonomy (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    code VARCHAR(64) NOT NULL,
    label VARCHAR(120) NOT NULL,
    description VARCHAR(255) NULL,
    is_system TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    UNIQUE KEY uq_ex_tax_org_code (organization_id, code),
    CONSTRAINT fk_ex_tax_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_submission_events (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    submission_id BIGINT UNSIGNED NOT NULL,
    actor_user_id BIGINT UNSIGNED NULL,
    event_type VARCHAR(64) NOT NULL,
    summary VARCHAR(500) NOT NULL,
    details_json JSON NULL,
    occurred_at DATETIME(6) NOT NULL,
    INDEX idx_ex_events_sub (organization_id, submission_id, occurred_at),
    CONSTRAINT fk_ex_events_sub_org FOREIGN KEY (submission_id, organization_id) REFERENCES email_submissions (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_ex_events_actor FOREIGN KEY (actor_user_id) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_report_snapshots (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    report_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    submission_id BIGINT UNSIGNED NOT NULL,
    case_id BIGINT UNSIGNED NOT NULL,
    version_number INT UNSIGNED NOT NULL,
    parser_version VARCHAR(32) NOT NULL,
    title VARCHAR(255) NOT NULL,
    snapshot_json LONGTEXT NOT NULL,
    rendered_html MEDIUMTEXT NOT NULL,
    sha256_hash CHAR(64) NOT NULL,
    generated_by BIGINT UNSIGNED NULL,
    generated_at DATETIME NOT NULL,
    UNIQUE KEY uq_ex_rep_sub_ver (organization_id, submission_id, version_number),
    INDEX idx_ex_rep_org (organization_id, generated_at),
    CONSTRAINT fk_ex_rep_sub_org FOREIGN KEY (submission_id, organization_id) REFERENCES email_submissions (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_ex_rep_actor FOREIGN KEY (generated_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_reporter_submissions (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    reporter_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    submission_id BIGINT UNSIGNED NULL,
    case_id BIGINT UNSIGNED NULL,
    reporter_email VARCHAR(320) NOT NULL,
    reporter_name VARCHAR(160) NULL,
    reporter_notes VARCHAR(1000) NULL,
    notification_status ENUM('received', 'under_review', 'confirmed_malicious', 'confirmed_benign', 'info_requested') NOT NULL DEFAULT 'received',
    last_notified_at DATETIME NULL,
    reported_at DATETIME NOT NULL,
    INDEX idx_ex_rep_sub_org (organization_id, reported_at),
    CONSTRAINT fk_ex_reporter_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_ex_reporter_sub FOREIGN KEY (submission_id) REFERENCES email_submissions (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_connector_configs (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    connector_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    connector_type ENUM('m365_graph', 'google_workspace', 'imap_forwarding', 'saml_sso', 'oidc_sso') NOT NULL,
    display_name VARCHAR(120) NOT NULL,
    enabled TINYINT(1) NOT NULL DEFAULT 0,
    tenant_identifier VARCHAR(255) NULL,
    target_mailbox VARCHAR(320) NULL,
    config_json JSON NOT NULL,
    credentials_encrypted TEXT NULL,
    credential_status ENUM('not_configured', 'configured', 'revoked', 'error') NOT NULL DEFAULT 'not_configured',
    last_sync_at DATETIME NULL,
    last_error VARCHAR(500) NULL,
    updated_by BIGINT UNSIGNED NULL,
    updated_at DATETIME NOT NULL,
    UNIQUE KEY uq_ex_conn_org_type (organization_id, connector_type, display_name),
    CONSTRAINT fk_ex_conn_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_ex_conn_actor FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_webhooks (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    webhook_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    name VARCHAR(120) NOT NULL,
    target_url VARCHAR(500) NOT NULL,
    event_types_json JSON NOT NULL,
    secret_encrypted TEXT NOT NULL,
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    created_by BIGINT UNSIGNED NULL,
    created_at DATETIME NOT NULL,
    CONSTRAINT fk_ex_wh_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_ex_wh_actor FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_webhook_deliveries (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    delivery_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    webhook_id BIGINT UNSIGNED NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    payload_sha256 CHAR(64) NOT NULL,
    payload_json JSON NOT NULL,
    signature_header VARCHAR(128) NOT NULL,
    status ENUM('queued', 'delivered', 'failed', 'blocked_ssrf') NOT NULL DEFAULT 'queued',
    http_status SMALLINT UNSIGNED NULL,
    attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
    error_message VARCHAR(500) NULL,
    delivered_at DATETIME NULL,
    created_at DATETIME NOT NULL,
    INDEX idx_ex_whd_org (organization_id, created_at),
    CONSTRAINT fk_ex_whd_wh FOREIGN KEY (webhook_id) REFERENCES email_webhooks (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
