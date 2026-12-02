# ThreatSuite — Unified Security Investigation & Intelligence Platform

ThreatSuite is a self-hosted, tenant-isolated security investigation workbench built with modular PHP 8.x MVC, MySQL/MariaDB (InnoDB + PDO prepared statements), Bootstrap 5, Lucide icons, and quarantined evidence storage.

> Authoritative specifications live in [docs/features_list.md](docs/features_list.md), [docs/ui_design.md](docs/ui_design.md), and [docs/external_vendor.md](docs/external_vendor.md).

## Release 1 — Secure Platform Foundation (Implemented)

1. **Modular PHP 8.x MVC & Security Core (`src/Core/`, `public/`)**
   - Public web root restricted to `public/` with strict CSP (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`.
   - PDO MySQL/InnoDB connection (`ATTR_EMULATE_PREPARES => false`, UTC session time zone).
   - Version-controlled SQL migrations (`database/migrations/`, `bin/migrate.php`).
   - Per-session CSRF protection on all state-changing HTTP requests.
2. **Organization & Tenant Isolation (`src/Modules/Organization/`)**
   - First-run setup (`/setup`) and Platform Owner organization registry (`/admin/platform/organizations`).
   - Organization profile, logo upload outside webroot, timezone/locale, retention & security governance settings, and `organization_settings_history`.
   - Server-side tenant scope resolved strictly from authenticated session membership; multi-organization switcher (`/organization/switch`).
3. **Authentication, Session Security & RBAC (`src/Modules/Auth/`, `src/Modules/Rbac/`)**
   - Argon2id password hashing, 12+ character mixed-class password policy, progressive IP+account login throttling.
   - Single-use SHA-256 hashed invitation and password-reset tokens.
   - DB-backed session inventory with idle & absolute timeouts, session ID rotation, and individual/bulk revocation.
   - 5 system roles (`platform_owner`, `org_admin`, `soc_lead`, `analyst`, `auditor`), 38 granular permissions, custom role creation, and last-active-administrator protection.
4. **Centralized User Activity & Security Audit Trail (`src/Modules/Audit/`)**
   - Append-only `audit_logs` with SHA-256 hash chaining (`prev_hash` / `event_hash`), automatic secret/URL-token redaction, and request correlation IDs.
   - Searchable Activity & Audit Viewer (`/admin/audit`), event detail drawer, audited CSV/JSON exports (with CSV formula-injection neutralization), and user self-history (`/account`).
5. **Case Management & Secure Evidence Vault (`src/Modules/Cases/`, `src/Modules/Evidence/`)**
   - Case lifecycle (`open`, `investigating`, `pending`, `closed` requiring closure summary), severity transitions with rationale, organization vs. case-restricted access policies, versioned notes, and chronological timeline.
   - Quarantined evidence storage outside webroot (`storage/quarantine/`), `finfo` MIME + magic-byte executable rejection, intake SHA-256 hashing, duplicate content detection, pre-download & on-demand SHA-256 verification, safe escaped text preview, legal hold, custody events, and JSON evidence manifest export.
6. **Shared Contracts (`src/Contracts/`)**
   - `ParserInterface` / `ParserResult`, `IocSightingDto` / `IocSightingRecorderInterface`, and `ProviderAdapterInterface` / `NormalizedEnrichmentResult` / `ProviderError` ready for Release 2 & 3 workbenches.

## Release 2 — Core Investigation Workbenches (Implemented)

1. **IOCVault (`src/Modules/IOCVault/`)**
   - Canonical tenant-scoped indicator store supporting `ipv4`, `ipv6`, `domain`, `url`, `email`, `md5`, `sha1`, and `sha256`.
   - Type-specific normalization preserving original observed values, URL path/query casing, and private/reserved IP flags.
   - Idempotent `ioc_sightings` linkage across cases/artifacts, TLP markings, analyst disposition overrides, CSV/JSON dry-run import preview + commit, and TLP-aware CSV/JSON export.
2. **EnvelopeX (`src/Modules/EnvelopeX/`)**
   - Quarantined `.eml` and pasted raw RFC 5322 header parsing without executing active HTML, scripts, or attachments.
   - `Received` hop chain analysis with clock-skew warnings, header-claimed SPF/DKIM/DMARC evaluation and alignment checks, bounded MIME recursion/decoding, link extraction with anchor-vs-href mismatch signals, attachment SHA-256 inventory, and analyst-controlled IOC promotion.
3. **LogSleuth (`src/Modules/LogSleuth/`)**
   - Streaming chunked parsing for Apache access, Nginx access, Linux `auth.log`/SSH, and Syslog formats with auto-detection and explicit source-timezone-to-UTC normalization.
   - Server-side event filtering with bounded ReDoS-safe regex search, unmatched line error reporting, and transparent rule detections (auth brute-force bursts, HTTP 4xx/5xx spikes, unusual methods, automation user-agents).
4. **Local Cross-Module Correlation Engine (`src/Modules/Correlations/`)**
   - Tenant-scoped, idempotent indicator matching against `IOCVault` and prior organization sightings, analyst dispositions (`needs_review`, `relevant`, `expected_benign`, `false_positive`), `/correlations` workbench, and Case Workspace IOC/Correlation tabs.

## Release 3 — Enrichment, Remaining Workbenches & Reporting (Implemented)

1. **URLScope (`src/Modules/URLScope/`)**
   - Passive URL decomposition, IDN/punycode & lexical lure analysis, sensitive query redaction, and optional SSRF-hardened redirect header & TLS inspection (`SsrfGuard` blocking loopback, RFC1918, link-local/cloud metadata, IPv4-mapped IPv6, and DNS rebinding via `CURLOPT_RESOLVE` pinning).
2. **DNSScope (`src/Modules/DNSScope/`)**
   - Multi-resolver queries (`system`, `google_doh`, `cloudflare_doh`) with internal-domain DoH blocking, `A`/`AAAA`/`MX`/`NS`/`TXT`/`CNAME`/`SOA`/`PTR` inspection, SPF lookup-limit & DMARC/DKIM policy parsing, Shannon label entropy & low-TTL heuristics.
3. **Provider Adapter Framework & Phase 1 Sources (`src/Modules/Providers/`)**
   - Shared `EnrichmentService` enforcing encrypted credential storage, explicit analyst confirmation, private/sensitive-URL policy blocking, response caching, daily per-org quotas, circuit breaker, and external-lookup audit logging.
   - Phase 1 adapters: `AbuseIPDB`, `PhishTank`, `IPinfo Lite`, `Google Public DNS DoH`, and `Cloudflare DoH`.
4. **Versioned Case Reports (`src/Modules/Reports/`)**
   - Immutable `report_snapshots` per case with configurable redaction profiles (`redact_emails`, `redact_ips`, `redact_url_queries`, `exclude_internal_notes`), printable HTML export, pure-PHP multi-page PDF 1.4 export (`SimplePdfWriter`), and export auditing.

## EnvelopeX Workbench & UI Redesign (Implemented)

1. **Wazuh / EUI v7–Compatible Dual-Theme Workbench UI (`public/assets/css/`, `public/assets/js/`)**
   - Centralized design tokens supporting Dark, Light, and System themes (`theme-init.js` + `theme.js`) without FOUC or inline CSP violations.
   - Self-hosted `Inter`, `Roboto Mono`, and `Manrope` typography, ThreatSuite brand assets (`public/assets/images/`), collapsible `240px`/`48px` sidebar, `48px` topbar with global search (`/search`), cross-case timeline (`/timeline`), and notification alerts.
2. **EnvelopeX Complete Phishing Investigation & Forensics (`src/Modules/EnvelopeX/`, `docs/envelopeX/`)**
   - Multi-mode submission (`.eml` single/batch drag-drop, raw headers, raw MIME, existing vault artifact), `zbateson/mail-mime-parser` (`^4.0`), DB-backed job queue (`bin/envelopex-worker.php`), SMTP relay trust rules, X-Headers registry, real SPF/DKIM (`openssl_verify`)/DMARC/ARC evaluation, isolated `<iframe sandbox>` HTML preview (`/envelopex/{uid}/body-sandbox`), PDF/Office/PE/ZIP/script/EXIF static inspection, ThreatFox/URLhaus/MalwareBazaar adapters, explainable risk scoring, verdict audit trail, 23-section HTML/PDF reports, employee reporting, M365/Gmail connectors, and HMAC-signed webhooks.

## Local Setup

1. Copy `.env.example` to `.env` and set `DB_*` credentials plus a 32-byte `APP_ENCRYPTION_KEY`:
   ```bash
   cp .env.example .env
   php -r "echo base64_encode(random_bytes(32)) . PHP_EOL;"
   ```
2. Provision MySQL/MariaDB database and user (see `database/setup.sql`), then run migrations and seed RBAC definitions:
   ```bash
   composer install
   php bin/migrate.php up
   php bin/seed.php
   ```
3. Optional async worker for queued EnvelopeX jobs:
   ```bash
   php bin/envelopex-worker.php --limit=20
   ```
4. Serve the `public/` directory (never the repository root):
   ```bash
   php -S 127.0.0.1:8000 -t public
   ```
4. Visit `http://127.0.0.1:8000/setup` to initialize your first organization and Organization Administrator.

## Automated Tests

```bash
./vendor/bin/phpunit
```

To also execute the MySQL integration suite (`tests/Integration/MySqlFoundationTest.php`), set `TEST_DB_USERNAME`, `TEST_DB_PASSWORD`, and `TEST_DB_DATABASE` in your environment or `.env`.
