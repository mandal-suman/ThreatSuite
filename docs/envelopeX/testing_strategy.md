# EnvelopeX — Testing Strategy

Automated verification resides in:
- `tests/Unit/EnvelopeXWorkbenchTest.php`
- `tests/Unit/EnvelopeXParserTest.php` (legacy backward-compatibility suite)
- `tests/Unit/ProviderAdaptersAndEnrichmentTest.php` & `tests/Unit/CaseAndVaultContractsTest.php` & `tests/Unit/CorrelationIdempotencyTest.php`

## Covered Categories
1. **MIME & Header Parsing:** Multipart nested `message/rfc822`, quoted-printable ISO-8859-1 conversion, duplicate singleton header flags, lookalike domain Levenshtein checks, Reply-To/Return-Path discrepancies, and X-Header classification (`X-Spam-Flag`, unknown preservation).
2. **Authentication Engine:** Ephemeral OpenSSL RSA key generation verifying genuine cryptographic DKIM `pass` and body-tamper `fail`, live SPF `ip4` policy evaluation, DMARC alignment, and ARC chain completeness checks.
3. **SMTP Trace:** Trusted CIDR relay matching vs untrusted lower hops and clock-skew delta flagging.
4. **Body & URL Safety:** `<script>`/`<form>`/`onclick`/`display:none`/external image blocking in `BodyAnalysisService`, obfuscated `hxxp`/`[.]` normalization, IP-literal detection, and anchor mismatch signals.
5. **Attachment Static Inspection:** PDF `/JavaScript` + `/Info` parsing, minimal PE COFF `MZ`/`PE\0\0` architecture parsing, and ZIP archive traversal (`../`) + script entry detection.
6. **Intel, Risk & Security:** `URLhaus`, `ThreatFox`, and `MalwareBazaar` mocked `HttpTransport` contracts, explainable risk scoring math, and Webhook SSRF loopback blocking (`127.0.0.1`).
7. **Live Integration & HTTP Smoke:** `php bin/migrate.php up`, CLI worker execution (`php bin/envelopex-worker.php`), PHP syntax lint (`php -l`), and HTTP route verification.
