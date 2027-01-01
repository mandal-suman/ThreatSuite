# ThreatSuite — STIX 2.1 Supported Object Matrix

ThreatSuite's `Stix21Converter` (`src/Modules/IOCVault/Stix21Converter.php`) implements a **focused, safe subset** of STIX 2.1. It does not claim full STIX 2.1 specification coverage.

| STIX 2.1 Object / Pattern | Import | Export | Notes |
|---|---:|---:|---|
| `ipv4-addr` | Yes | Yes (via `indicator`) | Normalized via `IocNormalizer` |
| `ipv6-addr` | Yes | Yes (via `indicator`) | Normalized via `IocNormalizer` |
| `domain-name` | Yes | Yes (via `indicator`) | IDN / case normalization preserved |
| `url` | Yes | Yes (via `indicator`) | Path/query casing preserved |
| `email-addr` | Yes | Yes (via `indicator`) | Normalized email address |
| `file` (`MD5`, `SHA-1`, `SHA-256`) | Yes | Yes (via `indicator`) | Hash-only; never imports executable bytes |
| `indicator` (simple equality patterns) | Yes | Yes | Complex STIX pattern expressions reported as unsupported |
| `marking-definition` (TLP) | Yes | Yes | Defaults conservatively to `TLP:AMBER`; never downgrades markings |
| `relationship` | Metadata skipped | Planned | Future graph export |
| `malware`, `attack-pattern`, `bundle` extensions | Unsupported (reported) | No | Listed explicitly in preview `unsupported` summary |
