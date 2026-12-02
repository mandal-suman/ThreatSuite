# EnvelopeX — Threat Intelligence & OSINT Integration

Built cleanly atop ThreatSuite's shared `EnrichmentService`, `ProviderRegistry`, and `IocRepository` (zero duplicate vendor clients):

- **Local First:** `ThreatEnrichmentService::matchLocalIocVault()` automatically checks all extracted URLs, domains, relay IPs, and attachment hashes against tenant `IOCVault` records, and `CorrelationService` creates idempotent cross-case correlations.
- **Explicit Analyst-Confirmed Providers:**
  - `AbuseIPDB` (IPv4/IPv6 reputation)
  - `IPinfo Lite` (Country & ASN context)
  - `PhishTank` (Phishing URL status)
  - `URLhaus` (Malware URL/host community lookup)
  - `ThreatFox` (IOC/malware family lookup)
  - `MalwareBazaar` (**Hash-only** `get_info` lookup; never uploads attachments or downloads malware binaries)
- **Privacy & Failure Isolation:** Private/loopback/internal indicators and URLs containing userinfo or sensitive query tokens are blocked from egress. Failed/timed-out/rate-limited lookups preserve their error status in `email_enrichment_results` and are never treated as benign verdicts.
