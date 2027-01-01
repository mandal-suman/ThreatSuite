-- 015: Case Tasks, Saved Searches, Governed Detection Rules, Suppressions, MITRE ATT&CK Reference & Notifications

CREATE TABLE IF NOT EXISTS case_tasks (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    task_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    case_id BIGINT UNSIGNED NOT NULL,
    title VARCHAR(200) NOT NULL,
    instructions VARCHAR(1000) NULL,
    task_category VARCHAR(64) NOT NULL DEFAULT 'investigation',
    priority ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
    status ENUM('todo', 'in_progress', 'blocked', 'completed', 'cancelled') NOT NULL DEFAULT 'todo',
    assignee_user_id BIGINT UNSIGNED NULL,
    created_by BIGINT UNSIGNED NULL,
    due_at DATETIME NULL,
    linked_entity_type VARCHAR(48) NULL,
    linked_entity_id VARCHAR(191) NULL,
    completion_note VARCHAR(500) NULL,
    completed_at DATETIME NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    INDEX idx_ctasks_org_case (organization_id, case_id, status),
    INDEX idx_ctasks_assignee (organization_id, assignee_user_id, status),
    CONSTRAINT fk_ctasks_case_org FOREIGN KEY (case_id, organization_id) REFERENCES cases (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_ctasks_assignee FOREIGN KEY (assignee_user_id) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT fk_ctasks_creator FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS saved_searches (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    search_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    owner_user_id BIGINT UNSIGNED NOT NULL,
    name VARCHAR(120) NOT NULL,
    scope_type ENUM('cases', 'artifacts', 'findings', 'iocs', 'correlations', 'reports', 'logsleuth') NOT NULL,
    visibility ENUM('private', 'organization') NOT NULL DEFAULT 'private',
    query_version VARCHAR(16) NOT NULL DEFAULT '1.0',
    query_definition_json JSON NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    INDEX idx_ssearch_org_owner (organization_id, owner_user_id, visibility),
    CONSTRAINT fk_ssearch_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_ssearch_owner FOREIGN KEY (owner_user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS detection_rules (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    rule_id VARCHAR(96) NOT NULL,
    rule_version VARCHAR(32) NOT NULL,
    organization_id BIGINT UNSIGNED NULL,
    module_key VARCHAR(64) NOT NULL,
    name VARCHAR(160) NOT NULL,
    description VARCHAR(500) NOT NULL,
    category VARCHAR(64) NOT NULL,
    default_severity ENUM('informational', 'low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    conditions_json JSON NOT NULL,
    threshold INT UNSIGNED NULL,
    window_seconds INT UNSIGNED NULL,
    mitre_technique_id VARCHAR(32) NULL,
    mitre_mapping_confidence ENUM('low', 'medium', 'high') NULL,
    author VARCHAR(120) NOT NULL DEFAULT 'ThreatSuite',
    created_at DATETIME NOT NULL,
    UNIQUE KEY uq_drules_id_ver (rule_id, rule_version),
    INDEX idx_drules_mod (module_key, enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS rule_suppressions (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    suppression_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    case_id BIGINT UNSIGNED NULL,
    rule_id VARCHAR(96) NOT NULL,
    rule_version VARCHAR(32) NULL,
    match_field VARCHAR(64) NOT NULL,
    match_value VARCHAR(255) NOT NULL,
    reason VARCHAR(500) NOT NULL,
    approved_by BIGINT UNSIGNED NULL,
    created_by BIGINT UNSIGNED NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    INDEX idx_rsupp_org_rule (organization_id, rule_id, expires_at),
    CONSTRAINT fk_rsupp_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_rsupp_approver FOREIGN KEY (approved_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT fk_rsupp_creator FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS platform_notifications (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    notification_uid CHAR(36) NOT NULL UNIQUE,
    organization_id BIGINT UNSIGNED NOT NULL,
    recipient_user_id BIGINT UNSIGNED NOT NULL,
    category VARCHAR(64) NOT NULL,
    severity ENUM('info', 'warning', 'critical') NOT NULL DEFAULT 'info',
    title VARCHAR(200) NOT NULL,
    message VARCHAR(500) NOT NULL,
    target_url VARCHAR(255) NULL,
    dedup_key VARCHAR(191) NULL,
    read_at DATETIME NULL,
    created_at DATETIME NOT NULL,
    UNIQUE KEY uq_pnotif_dedup (organization_id, recipient_user_id, dedup_key),
    INDEX idx_pnotif_inbox (organization_id, recipient_user_id, read_at, created_at),
    CONSTRAINT fk_pnotif_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_pnotif_user FOREIGN KEY (recipient_user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
