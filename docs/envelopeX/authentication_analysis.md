# EnvelopeX — Authentication Analysis Specification

Implemented in `ThreatSuite\Modules\EnvelopeX\AuthenticationService`:

1. **SPF (`evaluateSpf`):** Evaluates `Return-Path` (fallback `From`) domain against connecting candidate external IP via live DNS `TXT` (`DnsResolverService`). Supports `ip4`, `ip6`, `a`, `mx`, `include`, `redirect`, `all` qualifiers (`+`, `-`, `~`, `?`), enforces RFC 7208 max 10 DNS-lookup ceiling (`permerror`), and cross-checks header claims without blindly trusting `Authentication-Results`.
2. **DKIM (`verifyDkimSignature`):** Parses every `DKIM-Signature` independently (`v`, `a`, `d`, `s`, `c`, `h`, `bh`, `b`). Performs RFC 6376 `relaxed`/`simple` body canonicalization and body-hash comparison, retrieves `<selector>._domainkey.<d>` TXT public key, detects revoked keys (`p=`), and verifies cryptographic RSA-SHA256 / RSA-SHA1 signature using PHP `openssl_verify()`.
3. **DMARC (`evaluateDmarc`):** Queries `_dmarc.<domain>` (falling back to organizational parent domain), parses `p`, `sp`, `adkim`, `aspf`, `pct`, and evaluates real SPF & DKIM domain alignment independently.
4. **ARC Extension (`evaluateArc`):** Inspects `ARC-Seal`, `ARC-Message-Signature`, and `ARC-Authentication-Results` set completeness and chain validation (`cv=pass|fail|none`).
5. **Provenance Labeling:** Every verdict carries explicit `evidence_source` (`live_dns_crypto`, `live_dns_policy`, `header_claimed`, `arc_chain`, `unavailable`) and `verified_at` timestamp.
