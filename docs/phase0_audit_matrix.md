# Phase 0 — Repository Audit & Implementation Matrix

**Baseline Date:** 2027-01-01  
**Environment Verified:** PHP 8.5.4 CLI, PHPUnit 11.5.58, MySQL 8.4.13  
**Baseline Test Result:** 46 tests, 263 assertions — 2 pre-existing errors (`CaseAndVaultContractsTest::testCsrfVerificationRejectsMissingOrInvalidToken` CLI session header/save_path; `MySqlFoundationTest` skipped when `TEST_DB_*` unset or socket blocked in sandbox).

## Pre-existing Working Tree Observations
- `database/migrations/007_create_ioc_vault_tables.sql` — pre-existing MySQL 8.4 compatibility fix using `normalized_value_hash` generated column.
- `src/Modules/Cases/CaseRepository.php` — pre-existing MySQL 8.4 reserved keyword fix (`lead` → `lead_user`).
- `src/Views/auth/forgot_password.php` — pre-existing minor UI edit.
- `/agent/` excluded via `.gitignore` (commit `c3f5906`).

## Component Status Matrix

| Area | Existing Paths | Status | Action Planned |
|---|---|---|---|
| Provider Registry & Lifecycle | `src/Modules/Providers/ProviderRegistry.php`, `database/migrations/009_create_urlscope_dnsscope_and_providers.sql` | PARTIAL | Add lifecycle (`active`/`conditional`/`deprecated`), `access_model`, `commercial_status`, attribution, terms URL, separate vendor vs internal quotas, migration `013` |
| Provider Adapters (Retain/Update) | `DohAdapter.php`, `IpInfoLiteAdapter.php`, `PhishTankAdapter.php` | PARTIAL | Update `IpInfoLiteAdapter` (Lite-only + CC BY-SA 4.0 + private IP block), `PhishTankAdapter` (`checkurl.dev`, terms gate, UA, fragment strip, sensitive URL block) |
| Provider Adapters (Add) | `src/Modules/Providers/Adapters/` | MISSING | Add `CirclHashlookupAdapter`, `RdapAdapter` (IANA bootstrap), `FirstEpssAdapter`, `NvdCveAdapter` (5 req/30s global limiter) |
| Provider Adapters (Deprecate) | `AbuseIpDbAdapter.php`, `UrlhausAdapter.php`, `ThreatFoxAdapter.php`, `MalwareBazaarAdapter.php` | EXISTS (to retire) | Fail-closed stubs (zero network calls), disable via migration `013`, expire cache as historical, move to collapsed Deprecated UI section |
| Hardened HTTP Transport & Rate Limiter | `src/Modules/Providers/Adapters/HttpTransport.php` | PARTIAL | Add response-size cap, host allowlist enforcement, SSRF guard hook, jittered backoff, `RateLimiter` |
| Shared `InvestigationContext` & DTOs | `src/Contracts/`, `src/Modules/Rbac/AuthContext.php` | PARTIAL | Add `InvestigationContext`, `OperationalState`, `ArtifactReference`, `EvidenceReference`, `ObservationDto`, `FindingDto`, `RelationshipDto`, `AnalysisRunDto` |
| Unified Background Jobs | `bin/envelopex-worker.php`, `email_jobs` | PARTIAL | Generalize into `platform_jobs`, `JobHandlerInterface`, `JobRepository`, `JobDispatcher`, `JobWorker`, `bin/worker.php` (preserving `email_jobs`) |
| Analysis Runs & Unified Findings | `email_findings`, workbench tables | PARTIAL | Add `analysis_runs`, `platform_findings`, `finding_dispositions`, `AnalysisRunService`, `FindingService`, `/findings` workbench |
| Case Workspace Unification | `src/Modules/Cases/`, `src/Views/cases/show.php` | EXISTS | Add unified tabs (Tasks, Findings, Relationships, Reports), `case_tasks` + templates |
| Relationship Explorer | `src/Modules/Correlations/` | PARTIAL | Add `platform_relationships`, `RelationshipService`, `/relationships` one-hop explorer with accessible table + graph |
| Saved Searches | `src/Modules/Dashboard/DashboardController.php` | MISSING | Add `saved_searches`, allowlisted query validator, `SavedSearchService`, `/search/saved` |
| Versioned Rules & Suppressions | `LogSleuthParser.php`, workbench analyzers | PARTIAL | Add `RuleRegistry`, `SafeRuleEvaluator`, `RuleSuppressionService`, offline `MitreAttackCatalogue` |
| IOC Freshness & STIX 2.1 | `src/Modules/IOCVault/` | PARTIAL | Add freshness/expiry/allowlist + `Stix21Converter` (supported-object matrix, preview/commit/export) |
| Evidence & Audit Verification | `EvidenceVaultService.php`, `AuditService.php` | PARTIAL | Add `EvidenceIntegrityService`, `bin/verify-evidence.php`, `EvidenceManifestVerifier`, `AuditChainVerifier`, `bin/verify-audit.php` |
| Report Assurance | `src/Modules/Reports/` | PARTIAL | Add schema version, snapshot SHA-256, attribution notices, approval/sign-off workflow, structured JSON case bundle export |
| Workbench Hardening | EnvelopeX, LogSleuth, URLScope, DNSScope | EXISTS | Add message thread grouping, parser quality stats, PSL helper, CAA/SRV & resolver comparison |
| Operations & Health | None | MISSING | Add `HealthService`, `/admin/health`, `RetentionService` dry-run, `NotificationService`, backup/restore docs, CI workflow |
| P2 Extensions | None | MISSING | Add `CaseLinkService`, closure taxonomy, `IocWatchlistService` |

## Migration Plan
- `013_provider_catalogue_lifecycle.sql` — provider lifecycle, licensing, quota split, enrichment statuses, deprecation updates
- `014_create_platform_jobs_and_analysis_runs.sql` — unified job queue, attempts, heartbeats, analysis runs, platform findings & relationships
- `015_create_case_tasks_saved_searches_and_rules.sql` — case tasks, saved searches, detection rules, suppressions, ATT&CK catalogue, notifications
- `016_enhance_iocs_stix_and_integrity.sql` — IOC freshness/allowlists/feeds, evidence integrity checks, report approvals, case links, closure taxonomy, watchlists
