# EnvelopeX — Security Design & Threat Model

1. **Hostile Content Isolation:**
   - Untrusted email HTML never executes in ThreatSuite's origin: `BodyAnalysisService` strips `<script>`, `<iframe>`, `<object>`, `<embed>`, `<svg>`, `<form>`, `on*` handlers, `javascript:` URIs, and remote `<img>` trackers; `/envelopex/{uid}/body-sandbox` serves the sanitized fragment inside `<iframe sandbox>` with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'`.
   - Web application HTML output uses `$view->e(...)` escaping and strict CSP (`script-src 'self'; style-src 'self'`).
2. **Quarantine & Non-Executable Storage:**
   - Original emails and extracted attachments reside outside `public/` with `chmod 0640`, SHA-256 verification, and `application/octet-stream` download disposition.
   - Attachments are never executed or shelled out to external binaries; static analysis uses pure PHP byte/stream parsing with `ZipArchive` entry/ratio bomb guards.
3. **SSRF, Privacy & Egress Protection:**
   - External lookups require explicit analyst confirmation (`confirm_external=1`), never auto-upload raw emails or attachments, and reject private/loopback/internal IPs or sensitive query-token URLs.
   - Webhook endpoints undergo `SsrfGuard::validateAndResolveUrl()` and use HTTPS + HMAC-SHA256 signing (`X-EnvelopeX-Signature`).
4. **Tenant Isolation & Auditability:**
   - Composite InnoDB foreign keys `(submission_id, organization_id)` prevent cross-tenant child linkage.
   - Every ingestion, reprocess, download, verdict change, flag, report export, and connector mutation is written to ThreatSuite's hash-chained `audit_logs`.
