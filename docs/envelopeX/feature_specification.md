# EnvelopeX — Feature Specification (Core, Advanced & ThreatSuite Extensions)

Every capability is categorized transparently:
- **Core:** Principal phishing email forensics workflow comparable to documented PhishTool investigations.
- **Advanced:** Enterprise/MSP reporting, mailbox connectors, automation webhooks, and identity architecture.
- **ThreatSuite Extension:** Capabilities exploiting native IOCVault, URLScope, DNSScope, Case Vault, and Correlation Engine services.

| Capability Group | Classification | Acceptance Criteria & Implementation Status |
|---|---|---|
| Single/Multi `.eml` & Drag-Drop Upload | Core | Implemented (`POST /envelopex/analyze`, `eml_files[]`); quarantined in Evidence Vault |
| Raw Headers & Raw MIME Submission | Core | Implemented (`raw_headers`, `raw_mime`); staged as immutable vault artifact |
| Existing Artifact Submission & Duplicate Detection | ThreatSuite Extension | Implemented (`existing_artifact_uid`, `sha256_hash` org duplicate match) |
| MIME Tree (`multipart/*`, `message/rfc822`, charsets, inline/CID) | Core | Implemented via `EmailParserService` (`zbateson/mail-mime-parser` + depth/size caps) |
| Header Normalization, Duplicates, Malformed & Spoofing Checks | Core | Implemented (`HeaderAnalysisService` + side-by-side raw/decoded UI) |
| Received Lines / SMTP Trace + Trusted Infra Rules | Core | Implemented (`SMTPTraceService` + `email_trusted_relays` + DNSScope PTR pivot) |
| Maintainable X-Headers Registry & Tab | Core | Implemented (`XHeaderRegistry` + searchable UI tab + unknown preservation) |
| Real SPF / DKIM (OpenSSL RSA) / DMARC / ARC Verification | Core / Extension | Implemented (`AuthenticationService`, live DNS via `DnsResolverService` + explicit evidence labels; ARC is ThreatSuite Extension) |
| Plaintext, Isolated Sandboxed HTML & Raw Body Viewers | Core | Implemented (`BodyAnalysisService` + `/body-sandbox` `<iframe sandbox>` zero-script origin) |
| URL Extraction, Decomposition & Lexical Signals | Core | Implemented (`URLExtractionService` reusing `UrlLexicalAnalyzer` + URLScope/DNSScope pivots) |
| Attachment Hashing, Quarantine & Static Inspection | Core / Extension | Implemented (`AttachmentAnalysisService` + `StaticInspectionService`: PDF, Office OOXML/OLE2, PE, ZIP, Scripts, Images) |
| IOCVault Correlation & External Provider Enrichment | ThreatSuite Extension | Implemented (`AbuseIPDB`, `PhishTank`, `IPinfo Lite`, `URLhaus`, `ThreatFox`, `MalwareBazaar` hash-only) |
| Explainable Risk Scoring, Artefact Flagging & Verdict History | Core | Implemented (`ClassificationService`, `ResolutionService`, `email_verdicts`) |
| Multi-Criteria Submission History & Reprocessing | Core | Implemented (`EmailHistoryService`, `POST /envelopex/{uid}/reprocess`, `bin/envelopex-worker.php`) |
| Immutable Forensic HTML & PDF Reports (23 Sections) | Core | Implemented (`EmailReportService` -> `email_report_snapshots` HTML/PDF) |
| Employee Phishing Reporting Portal & Safe Notifications | Advanced | Implemented (`/envelopex/report-phishing`, `/envelopex/enterprise`) |
| M365 Graph & Google Workspace Mailbox Connectors | Advanced | Implemented (`EmailConnectorService`, encrypted OAuth tokens, real Graph/Gmail fetch; requires org OAuth bearer token) |
| Signed Automation Webhooks & SSO/SAML Policy Store | Advanced | Implemented (`WebhookService` HMAC-SHA256 + `SsrfGuard`; SSO/SAML metadata store) |
