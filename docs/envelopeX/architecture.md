# EnvelopeX — Architecture & Component Boundaries

**Module:** `ThreatSuite\Modules\EnvelopeX`  
**Benchmark Reference:** PhishTool investigation workflow mapped onto ThreatSuite's PHP 8.x MVC + MySQL/MariaDB architecture.

## Layer 1 — Presentation Layer (`src/Views/envelopex/`)
- `index.php`: Multi-mode submission intake (`.eml` single/multi drag-and-drop, raw RFC 5322 headers, raw MIME source, existing Evidence Vault artifacts) + historical search & filter inventory.
- `show.php`: 11-tab forensic investigation workbench (`Overview`, `Headers`, `Received Lines`, `X-Headers`, `Security`, `Email Body`, `Message URLs`, `Attachments`, `Threat Intel`, `Resolution`, `History`).
- `show_legacy.php`: Backward-compatible reader for pre-v2 `envelopex_analyses` rows.
- `enterprise.php`: Organization trusted mail relay rules, custom classification taxonomy, employee phishing reporting portal, M365/Google Workspace/Forwarding/SSO connector configs, and signed automation webhooks.
- Sandboxed preview endpoint (`GET /envelopex/{uid}/body-sandbox`): Isolated `<iframe sandbox>` HTML response with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'`.

## Layer 2 — Application / Domain Layer (`src/Modules/EnvelopeX/`)
| Service | Responsibility |
|---|---|
| `EmailIngestionService` | Orchestrates intake, Evidence Vault quarantine, duplicate SHA-256 checks, `email_jobs` queueing, reprocessing, and pipeline execution |
| `EmailParserService` | Standards-based MIME & RFC 5322 parsing powered by `zbateson/mail-mime-parser` (`^4.0`, BSD-2-Clause) with depth/size limits and malformed fallback |
| `HeaderAnalysisService` | Header normalization, duplicate/malformed detection, sender/display-name/Reply-To/Return-Path/IDN/lookalike checks |
| `SMTPTraceService` | `Received` chain reconstruction, chronological sorting, inter-hop deltas, clock skew warnings, and `email_trusted_relays` trust assessment |
| `XHeaderRegistry` / `XHeaderAnalysisService` | Data-driven classification of extended headers (`X-Originating-IP`, Microsoft/Google/SpamAssassin headers) + unknown header preservation |
| `AuthenticationService` | Real SPF RFC 7208 evaluator (10-lookup limit), cryptographic DKIM RFC 6376 verification (`openssl_verify`), DMARC policy/alignment, and ARC chain check |
| `BodyAnalysisService` | Plaintext viewer, HTML sanitization (`DOMDocument` stripping scripts/forms/handlers/remote images), hidden element count, iframe isolation |
| `URLExtractionService` | Extracts and decomposes links from text, HTML anchors/forms/images, obfuscated `hxxp`/`[.]` forms, and nested `message/rfc822` parts |
| `AttachmentAnalysisService` | Safe non-executable attachment quarantine (`storage/quarantine/envelopex_attachments/`), MD5/SHA-1/SHA-256 hashing, MIME mismatch detection |
| `StaticInspectionService` | Non-executing static forensics for PDF, OOXML/OLE2 Office, PE32/PE32+ executables, ZIP archives (bomb & path-traversal checks), scripts, and images |
| `IndicatorExtractionService` | Builds canonical `IocSightingDto` list for the Correlation Engine and optional IOCVault promotion |
| `ThreatEnrichmentService` | Local IOCVault matching + explicit analyst-confirmed external lookups via shared `EnrichmentService` (`URLhaus`, `ThreatFox`, `MalwareBazaar`, `AbuseIPDB`, `PhishTank`, `IPinfo Lite`) |
| `ClassificationService` | Explainable 0–100 risk breakdown across 8 evidence buckets + org-extensible taxonomy |
| `ResolutionService` | Assignment, artefact flagging, tags, notes, verdict/classification transitions (`email_verdicts` audit history), resolve/reopen |
| `EmailHistoryService` | Multi-criteria indexed search across submissions, URLs, hops, and attachment hashes |
| `EmailReportService` | Immutable versioned `email_report_snapshots` covering all 23 sections + HTML and PDF exports (`SimplePdfWriter`) |
| `EmailConnectorService` | Encrypted M365 Graph (`Mail.Read`) / Google Workspace (`gmail.readonly`) / Forwarding / SSO-SAML configs + Employee Phishing Reporting workflow |
| `WebhookService` | SSRF-validated HTTPS endpoints with HMAC-SHA256 payload signatures and delivery tracking |

## Layer 3 — Shared ThreatSuite Infrastructure Reused
- `EvidenceVaultService` & `EvidenceRepository`: Raw `.eml`/header quarantine & custody logging.
- `CaseService` & `CaseRepository`: Tenant/case access policy enforcement & case timeline events.
- `IocVaultService`, `IocNormalizer`, `IocRepository`: Canonical deduplicated IOC persistence.
- `CorrelationService`: Cross-module tenant-scoped matching against IOCVault and historical sightings.
- `UrlLexicalAnalyzer`, `SsrfGuard`, `DnsResolverService`, `DnsPolicyParser`, `EnrichmentService`, `SimplePdfWriter`, `AuditService`, `RbacService`, `Crypto`.
