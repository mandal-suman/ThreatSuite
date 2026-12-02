-- 006: Evidence Vault (quarantined artifacts, custody events) and shared parser runs

CREATE TABLE artifacts (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    artifact_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    case_id BIGINT UNSIGNED NOT NULL,
    origin_module VARCHAR(64) NOT NULL DEFAULT 'evidence_vault',
    artifact_type VARCHAR(64) NOT NULL,
    original_filename VARCHAR(255) NOT NULL,
    storage_key VARCHAR(255) NOT NULL UNIQUE,
    file_size BIGINT UNSIGNED NOT NULL,
    mime_type_detected VARCHAR(128) NOT NULL,
    sha256_hash CHAR(64) NOT NULL,
    is_duplicate_content TINYINT(1) NOT NULL DEFAULT 0,
    duplicate_of_artifact_id BIGINT UNSIGNED NULL,
    uploaded_by BIGINT UNSIGNED NOT NULL,
    ingested_at DATETIME NOT NULL,
    parser_status ENUM('pending', 'completed', 'partial', 'failed', 'not_applicable') NOT NULL DEFAULT 'not_applicable',
    parser_version VARCHAR(64) NULL,
    parsed_result_version INT UNSIGNED NULL,
    integrity_status ENUM('verified', 'mismatch', 'pending') NOT NULL DEFAULT 'verified',
    last_verified_at DATETIME NULL,
    legal_hold TINYINT(1) NOT NULL DEFAULT 0,
    retention_expires_at DATETIME NULL,
    deleted_at DATETIME NULL,
    deleted_by BIGINT UNSIGNED NULL,
    INDEX idx_artifacts_org_case (organization_id, case_id, ingested_at),
    INDEX idx_artifacts_org_sha256 (organization_id, sha256_hash),
    UNIQUE KEY uq_artifacts_id_org (id, organization_id),
    CONSTRAINT fk_artifacts_case_org FOREIGN KEY (case_id, organization_id) REFERENCES cases (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_artifacts_uploader FOREIGN KEY (uploaded_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_artifacts_dup FOREIGN KEY (duplicate_of_artifact_id) REFERENCES artifacts (id) ON DELETE SET NULL,
    CONSTRAINT fk_artifacts_deleter FOREIGN KEY (deleted_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE evidence_custody_events (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    artifact_id BIGINT UNSIGNED NOT NULL,
    case_id BIGINT UNSIGNED NOT NULL,
    actor_user_id BIGINT UNSIGNED NULL,
    event_type VARCHAR(64) NOT NULL,
    sha256_at_event CHAR(64) NOT NULL,
    details_json JSON NULL,
    occurred_at DATETIME(6) NOT NULL,
    INDEX idx_custody_artifact_time (organization_id, artifact_id, occurred_at),
    CONSTRAINT fk_custody_artifact_org FOREIGN KEY (artifact_id, organization_id) REFERENCES artifacts (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_custody_actor FOREIGN KEY (actor_user_id) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE parser_runs (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    artifact_id BIGINT UNSIGNED NOT NULL,
    case_id BIGINT UNSIGNED NOT NULL,
    module_key VARCHAR(64) NOT NULL,
    parser_version VARCHAR(64) NOT NULL,
    status ENUM('pending', 'completed', 'partial', 'failed') NOT NULL,
    duration_ms INT UNSIGNED NOT NULL DEFAULT 0,
    quality_metrics_json JSON NULL,
    safe_error_code VARCHAR(64) NULL,
    started_at DATETIME(6) NOT NULL,
    completed_at DATETIME(6) NULL,
    INDEX idx_parser_runs_artifact (organization_id, artifact_id, started_at),
    CONSTRAINT fk_parser_runs_artifact_org FOREIGN KEY (artifact_id, organization_id) REFERENCES artifacts (id, organization_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
