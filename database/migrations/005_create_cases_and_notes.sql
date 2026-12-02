-- 005: Case management, case access members, versioned notes, and timeline events

CREATE TABLE cases (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    case_key VARCHAR(32) NOT NULL,
    title VARCHAR(200) NOT NULL,
    summary TEXT NOT NULL,
    category VARCHAR(64) NOT NULL DEFAULT 'general',
    severity ENUM('informational', 'low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
    status ENUM('open', 'investigating', 'pending', 'closed') NOT NULL DEFAULT 'open',
    access_policy ENUM('organization', 'restricted') NOT NULL DEFAULT 'organization',
    lead_analyst_id BIGINT UNSIGNED NULL,
    created_by BIGINT UNSIGNED NOT NULL,
    closure_summary TEXT NULL,
    closed_by BIGINT UNSIGNED NULL,
    closed_at DATETIME NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    UNIQUE KEY uq_cases_org_key (organization_id, case_key),
    UNIQUE KEY uq_cases_id_org (id, organization_id),
    INDEX idx_cases_org_status_sev (organization_id, status, severity),
    INDEX idx_cases_org_lead (organization_id, lead_analyst_id),
    INDEX idx_cases_org_updated (organization_id, updated_at),
    CONSTRAINT fk_cases_org FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_cases_lead FOREIGN KEY (lead_analyst_id) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT fk_cases_creator FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_cases_closer FOREIGN KEY (closed_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE case_members (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    case_id BIGINT UNSIGNED NOT NULL,
    user_id BIGINT UNSIGNED NOT NULL,
    access_level ENUM('lead', 'collaborator', 'viewer') NOT NULL DEFAULT 'collaborator',
    added_by BIGINT UNSIGNED NULL,
    added_at DATETIME NOT NULL,
    UNIQUE KEY uq_case_member (case_id, user_id),
    INDEX idx_case_members_org_user (organization_id, user_id),
    CONSTRAINT fk_case_members_case_org FOREIGN KEY (case_id, organization_id) REFERENCES cases (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_case_members_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_case_members_actor FOREIGN KEY (added_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE case_notes (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    case_id BIGINT UNSIGNED NOT NULL,
    author_id BIGINT UNSIGNED NOT NULL,
    visibility ENUM('internal', 'report_visible') NOT NULL DEFAULT 'internal',
    body TEXT NOT NULL,
    version INT UNSIGNED NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    INDEX idx_case_notes_case_time (organization_id, case_id, created_at),
    CONSTRAINT fk_case_notes_case_org FOREIGN KEY (case_id, organization_id) REFERENCES cases (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_case_notes_author FOREIGN KEY (author_id) REFERENCES users (id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE case_note_revisions (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    case_note_id BIGINT UNSIGNED NOT NULL,
    version INT UNSIGNED NOT NULL,
    body TEXT NOT NULL,
    edited_by BIGINT UNSIGNED NOT NULL,
    edited_at DATETIME NOT NULL,
    INDEX idx_note_revisions_note (case_note_id, version),
    CONSTRAINT fk_note_rev_note FOREIGN KEY (case_note_id) REFERENCES case_notes (id) ON DELETE CASCADE,
    CONSTRAINT fk_note_rev_editor FOREIGN KEY (edited_by) REFERENCES users (id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE case_events (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    organization_id BIGINT UNSIGNED NOT NULL,
    case_id BIGINT UNSIGNED NOT NULL,
    actor_user_id BIGINT UNSIGNED NULL,
    event_type VARCHAR(64) NOT NULL,
    summary VARCHAR(255) NOT NULL,
    details_json JSON NULL,
    occurred_at DATETIME(6) NOT NULL,
    INDEX idx_case_events_case_time (organization_id, case_id, occurred_at),
    CONSTRAINT fk_case_events_case_org FOREIGN KEY (case_id, organization_id) REFERENCES cases (id, organization_id) ON DELETE CASCADE,
    CONSTRAINT fk_case_events_actor FOREIGN KEY (actor_user_id) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
