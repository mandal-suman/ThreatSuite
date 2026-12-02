# EnvelopeX — URL Extraction & Safe Inspection

- **Extraction Sources (`URLExtractionService`):** Plaintext URLs, obfuscated `hxxp://` / `[.]` patterns, HTML `<a href>`, `<area href>`, `<img src>`, `<form action>`, and nested `message/rfc822` content.
- **Decomposition:** Extracts `original_url`, `redacted_url` (masking sensitive query tokens), `normalized_url`, `scheme`, `host`, `subdomain`, `domain`, `tld`, `port`, `path_str`, `query_str`, `fragment_str`, `punycode_host`, `is_ip_literal`, `is_shortener`, and `domain_mismatch` (anchor display domain vs href).
- **Safe Pivots:** Analysts pivot extracted URLs directly to **URLScope** (`/urlscope?case_id=...&url=...`) and hostnames to **DNSScope** (`/dnsscope?case_id=...&target=...`). URLScope enforces `SsrfGuard` (blocking private, loopback, metadata, IPv4-mapped IPv6, and DNS rebinding), strict hop/timeout/size caps, and header-only redirect inspection without browser JS execution.
