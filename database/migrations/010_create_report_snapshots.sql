-- 010: Immutable versioned case report snapshots

CREATE TABLE IF NOT EXISTS report_snapshots (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    report_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    case_id BIGINT UNSIGNED NOT NULL,
    version_number INT UNSIGNED NOT NULL,
    title VARCHAR(255) NOT NULL,
    redaction_profile_json JSON NOT NULL,
    snapshot_json LONGTEXT NOT NULL,
    rendered_html MEDIUMTEXT NOT NULL,
    sha256_hash CHAR(64) NOT NULL,
    analyst_conclusion TEXT NULL,
    case_updated_at_snapshot DATETIME NOT NULL,
    generated_by BIGINT UNSIGNED NULL,
    generated_at DATETIME NOT NULL,
    UNIQUE KEY uq_report_case_ver (organization_id, case_id, version_number),
    INDEX idx_reports_org_time (organization_id, generated_at),
    CONSTRAINT fk_reports_case_org FOREIGN KEY (case_id, organization_id) REFERENCES cases (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_reports_actor FOREIGN KEY (generated_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
