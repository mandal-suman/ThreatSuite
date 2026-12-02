# EnvelopeX — Implementation Status

**Last Verified:** 2026-12-02  
**Milestones 1–7:** Implemented and verified against local MariaDB 11.8.6 + PHP 8.5.4 + PHPUnit 11.5.58.

## Completed
- **Milestone 1 (Foundation):** Normalized relational schema (`011` + `012`), `zbateson/mail-mime-parser` integration (`EmailParserService`), multi-input `EmailIngestionService`, Evidence Vault quarantine, SHA-256 deduplication, `email_jobs` DB queue + CLI `bin/envelopex-worker.php`.
- **Milestone 2 (Email Forensics):** `HeaderAnalysisService`, `SMTPTraceService` + `email_trusted_relays`, `XHeaderRegistry` + `XHeaderAnalysisService`, real `AuthenticationService` (SPF RFC 7208, OpenSSL DKIM RFC 6376, DMARC alignment, ARC chain), and `BodyAnalysisService` + isolated `/envelopex/{uid}/body-sandbox` `<iframe sandbox>`.
- **Milestone 3 (URL & Attachment Analysis):** `URLExtractionService`, `AttachmentAnalysisService`, `StaticInspectionService` (PDF, OOXML/OLE2 Office, PE COFF headers, ZIP archives with bomb/traversal guards, scripts, EXIF images), and `IndicatorExtractionService`.
- **Milestone 4 (Threat Intelligence):** Added `UrlhausAdapter`, `ThreatFoxAdapter`, `MalwareBazaarAdapter` (hash-only `get_info`), `ThreatEnrichmentService`, local IOCVault matching, and one-click URLScope/DNSScope pivots.
- **Milestone 5 (Analyst Workflow):** `ClassificationService` (explainable 0–100 score + org taxonomy), `ResolutionService` (assignment, flagging, notes, tags, verdict history, resolve/reopen), `EmailHistoryService` (multi-criteria search & pagination), `EmailReportService` (23-section immutable HTML/PDF snapshots).
- **Milestone 6 (Enterprise Capabilities):** Employee phishing reporting workflow (`/envelopex/report-phishing`), `EmailConnectorService` (encrypted M365 Graph / Gmail / Forwarding / SAML-OIDC configurations + real Graph/Gmail sync clients), and SSRF-validated HMAC-signed `WebhookService`.
- **Milestone 7 (Validation):** Dedicated unit & security tests in `tests/Unit/EnvelopeXWorkbenchTest.php` and HTTP/CLI smoke checks.

## Known Operational Dependencies & Limitations
- **Live External Lookups & Mailbox Connectors:** M365 Graph (`Mail.Read`), Gmail API (`gmail.readonly`), AbuseIPDB, PhishTank, IPinfo Lite, URLhaus, ThreatFox, and MalwareBazaar require valid organization API keys or OAuth bearer tokens configured at runtime; when unconfigured or offline, EnvelopeX preserves `unavailable` / `error` status without failing local forensics or assuming benign verdicts.
- **SSO/SAML Identity Assertions:** Organization SAML/OIDC metadata storage is implemented in `email_connector_configs`, while IdP assertion login endpoints remain governed by ThreatSuite's core session/auth policy without bypassing core RBAC.
- **Isolated Web Capture / Headless Browser Screenshot:** Per Section G4, optional third-party URL screenshots are delegated to `urlscan.io` analyst action concepts or an isolated external runner; local PHP never executes remote URLs in a headless browser.
