-- 016: IOC Freshness/Allowlists/Feeds, Evidence Integrity Checks, Report Approvals, Case Links, Closure Taxonomy & Watchlists

CREATE TABLE IF NOT EXISTS ioc_allowlists (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    allowlist_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    case_id BIGINT UNSIGNED NULL,
    indicator_type ENUM('ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256') NOT NULL,
    normalized_value VARCHAR(768) NOT NULL,
    reason VARCHAR(500) NOT NULL,
    created_by BIGINT UNSIGNED NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    INDEX idx_ioc_allow_org (organization_id, indicator_type, expires_at),
    CONSTRAINT fk_ioc_allow_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_ioc_allow_actor FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ioc_watchlists (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    watchlist_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    indicator_type ENUM('ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256') NOT NULL,
    normalized_value VARCHAR(768) NOT NULL,
    label VARCHAR(160) NOT NULL,
    reason VARCHAR(500) NULL,
    created_by BIGINT UNSIGNED NULL,
    expires_at DATETIME NOT NULL,
    last_matched_at DATETIME NULL,
    match_count INT UNSIGNED NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    INDEX idx_ioc_wl_org (organization_id, indicator_type, expires_at),
    CONSTRAINT fk_ioc_wl_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_ioc_wl_actor FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS evidence_integrity_checks (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    check_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    artifact_id BIGINT UNSIGNED NOT NULL,
    expected_sha256 CHAR(64) NOT NULL,
    computed_sha256 CHAR(64) NULL,
    result ENUM('verified', 'mismatch', 'missing_file', 'error') NOT NULL,
    worker_id VARCHAR(128) NULL,
    safe_reason VARCHAR(255) NULL,
    checked_at DATETIME NOT NULL,
    INDEX idx_evd_chk_org (organization_id, result, checked_at),
    INDEX idx_evd_chk_art (artifact_id, checked_at),
    CONSTRAINT fk_evd_chk_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS report_approvals (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    approval_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    report_snapshot_id BIGINT UNSIGNED NOT NULL,
    decision ENUM('approved', 'rejected', 'changes_requested') NOT NULL,
    comment VARCHAR(500) NULL,
    actor_user_id BIGINT UNSIGNED NULL,
    decided_at DATETIME NOT NULL,
    INDEX idx_rep_app_snap (report_snapshot_id, decided_at),
    CONSTRAINT fk_rep_app_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_rep_app_actor FOREIGN KEY (actor_user_id) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS case_links (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    link_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    source_case_id BIGINT UNSIGNED NOT NULL,
    target_case_id BIGINT UNSIGNED NOT NULL,
    relation_type ENUM('same_ioc', 'same_sender_infra', 'same_artifact_hash', 'analyst_linked', 'possible_campaign') NOT NULL,
    explanation VARCHAR(500) NOT NULL,
    analyst_confirmed TINYINT(1) NOT NULL DEFAULT 0,
    created_by BIGINT UNSIGNED NULL,
    created_at DATETIME NOT NULL,
    UNIQUE KEY uq_clinks_pair (organization_id, source_case_id, target_case_id, relation_type),
    CONSTRAINT fk_clinks_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_clinks_src FOREIGN KEY (source_case_id, organization_id) REFERENCES cases (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_clinks_tgt FOREIGN KEY (target_case_id, organization_id) REFERENCES cases (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_clinks_actor FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE cases
    ADD COLUMN closure_code ENUM(
        'confirmed_malicious', 'suspicious_inconclusive', 'expected_benign',
        'false_positive', 'policy_violation', 'insufficient_evidence'
    ) NULL AFTER closure_summary;

ALTER TABLE report_snapshots
    ADD COLUMN schema_version VARCHAR(16) NOT NULL DEFAULT '2.0' AFTER version_number,
    ADD COLUMN snapshot_sha256 CHAR(64) NULL AFTER rendered_html,
    ADD COLUMN approval_status ENUM('draft', 'approved', 'rejected', 'changes_requested') NOT NULL DEFAULT 'draft' AFTER snapshot_sha256;
