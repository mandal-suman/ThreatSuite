# EnvelopeX — Email Processing Pipeline

```text
Input (.eml upload / batch / raw headers / raw MIME / vault artifact / reporter / connector)
  -> EvidenceVaultService (Validate type, size, quarantine outside webroot, SHA-256, custody event)
  -> SubmissionRepository::createSubmission + duplicate SHA-256 check + email_jobs enqueue
  -> EmailParserService (zbateson/mail-mime-parser: bounded headers, MIME tree, charset normalization)
  -> Parallel Analytical Stage:
       1. HeaderAnalysisService (identity normalization, duplicates, spoofing checks)
       2. XHeaderAnalysisService (XHeaderRegistry classification)
       3. SMTPTraceService (chronological hops, delay delta, clock skew, trusted relay assessment)
       4. AuthenticationService (live SPF, OpenSSL DKIM, DMARC alignment, ARC chain)
       5. BodyAnalysisService (plaintext + DOMDocument HTML sanitization + blocked images)
       6. URLExtractionService (extraction + UrlLexicalAnalyzer decomposition)
       7. AttachmentAnalysisService + StaticInspectionService (quarantine, MD5/SHA-1/SHA-256, PDF/Office/PE/ZIP/Script/Image)
  -> ClassificationService::assessExplainableRisk (0–100 categorized findings score)
  -> Normalized Relational Persistence (email_headers, email_received_hops, ..., email_findings)
  -> IndicatorExtractionService + CorrelationService (IOCVault & cross-case match)
  -> AuditService + CaseRepository::recordEvent + WebhookService (optional HTTPS HMAC alert)
```

Asynchronous execution via CLI worker: `php bin/envelopex-worker.php --limit=20` claims `email_jobs` idempotently using `locked_until` leases and retry limits (`max_attempts=3`).
