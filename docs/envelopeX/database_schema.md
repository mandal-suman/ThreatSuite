# EnvelopeX — Database Schema

Migrations:
- `database/migrations/011_create_envelopex_submissions_and_parsed_entities.sql`
- `database/migrations/012_create_envelopex_workflow_and_enterprise.sql`
- Reuses existing `organizations`, `users`, `cases`, `artifacts`, `iocs`, `correlations`, `external_providers`, `external_enrichments`, and `audit_logs`.

## Normalized Tables (All Enforcing `organization_id` Scope & Composite InnoDB FKs)
1. `email_submissions`: Core submission index (UID, org/case/artifact FKs, `source_type`, `processing_status`, `resolution_status`, `verdict`, `classification_code`, `severity`, `risk_score`, duplicate link, identity fields, SHA-256, timing).
2. `email_headers`: Ordered RFC 5322 headers preserving raw and decoded values, X-Header flags/category, malformed & suspicious flags.
3. `email_received_hops`: Chronological and header-ordered SMTP relay hops with sending/receiving IPs, protocol, TLS, UTC timestamp, `delay_seconds`, `clock_skew_warning`, and `trust_level`.
4. `email_authentication_results`: Independent SPF, DKIM (per signature), DMARC, and ARC records with `evidence_source`, `alignment_status`, policy raw TXT, and explanation.
5. `email_mime_parts`: Hierarchical MIME tree (`part_index`, `parent_part_index`, `depth`, `mime_type`, charset, CTE, `content_id`, SHA-256, decoded text body).
6. `email_urls`: Extracted URLs with original, redacted, normalized URLs, host/subdomain/domain/tld/port/path/query/fragment, punycode, shortener, and mismatch flags.
7. `email_attachments` & `email_attachment_analysis`: Non-executable quarantined attachment inventory (MD5/SHA-1/SHA-256, declared vs detected MIME, MIME mismatch, quarantine storage key) linked 1:1 with static inspection metadata (`metadata_json`, `strings_preview_json`, `extracted_iocs_json`, `risk_signals_json`).
8. `email_jobs`: Database-backed idempotent async/retry execution queue (`queued`, `running`, `completed`, `failed`, `retrying`).
9. `email_findings`: Structured explainable findings (`category`, `code`, `observed_value`, `source_location`, `technical_result`, `severity`, `confidence`, `evidence_ref`, `risk_points`, `analyzer_version`).
10. `email_flagged_artifacts`: Analyst-flagged indicators with rationale and evidence links.
11. `email_verdicts`, `email_notes`, `email_tags`, `email_submission_events`: Complete analyst workflow & resolution audit trail.
12. `email_enrichment_results`: External lookup snapshots per submission indicator preserving `status` (`success`, `no_match`, `rate_limited`, `timeout`, `error`, `blocked`).
13. `email_trusted_relays`, `email_classification_taxonomy`, `email_report_snapshots`, `email_reporter_submissions`, `email_connector_configs`, `email_webhooks`, `email_webhook_deliveries`: Enterprise governance, reporting snapshots, and integrations.
