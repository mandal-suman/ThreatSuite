# ThreatSuite — Provider Licensing & Terms Review

**Last Review Date:** 2027-01-01  
**Baseline Specification:** External Intelligence Provider Refactor

## Retained / Active Providers

| Provider | Access Model | Commercial Status | Attribution Required | Notes & Official Links |
|---|---|---|---|---|
| Google Public DNS (DoH JSON) | Public, no key | Allowed | No | Public resolver only, not IOC reputation. [Docs](https://developers.google.com/speed/public-dns/docs/doh/json) |
| Cloudflare 1.1.1.1 (DoH JSON) | Public, no key | Allowed | No | Public resolver only, not IOC reputation. [Docs](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/) |
| IPinfo Lite | Free API key | Allowed w/ attribution | Yes (CC BY-SA 4.0) | Country, continent, basic ASN only. Not abuse reputation. [Lite](https://ipinfo.io/lite) |
| CIRCL Hashlookup | Public, no key | Allowed w/ attribution | Yes (CC-BY) | Known-file dataset match only (MD5/SHA-1/SHA-256). [Service](https://new.circl.lu/services/hashlookup/) · [OpenAPI](https://hashlookup.circl.lu/swagger.json) |
| IANA-Bootstrap RDAP | Public, no key | Allowed | No | RFC 9224 bootstrap; registrant PII stripped by policy. [Bootstrap](https://data.iana.org/rdap/dns.json) · [ICANN](https://www.icann.org/en/contracted-parties/registry-operators/resources/registration-data-access-protocol) |
| FIRST EPSS | Public, no key | Allowed w/ attribution | Yes | Daily CVE exploitation-likelihood context only. [API](https://api.first.org/epss/) · [Guidance](https://www.first.org/epss/data) |
| NIST NVD CVE API 2.0 | Public, no key | Allowed w/ attribution | Yes (non-endorsement notice) | Global rolling limit: 5 req / 30s unauthenticated. [Docs](https://nvd.nist.gov/developers/start-here) |

## Conditional Provider

| Provider | Status | Reason | Official Links |
|---|---|---|---|
| PhishTank | Conditional (disabled by default) | FAQ permits commercial API use, but terms page references Cisco EULA; administrator must confirm current Cisco terms and provide `app_key` before enabling. | [API Info](https://data.dev.phishtank.com/api_info.php) · [FAQ](https://phishtank.net/faq.php) · [Terms](https://phishtank.org/terms.php) |

## Deprecated / Retired Providers

Disabled by migration `013_provider_catalogue_lifecycle.sql`. Adapters fail closed (zero outbound calls). Historical records remain preserved and marked `Historical — provider retired`.

- **AbuseIPDB Free / Individual** — Free/Individual plans prohibit commercial use. [Terms](https://www.abuseipdb.com/legal)
- **URLhaus Community API** — Not licensed for commercial products/services. [abuse.ch/Spamhaus Licensing](https://www.spamhaus.com/resource-center/abuse-ch-api-whats-new-and-whats-coming/)
- **ThreatFox Community API** — Not licensed for commercial products/services (and drops IOCs >6 months old). [FAQ](https://threatfox.abuse.ch/faq/)
- **MalwareBazaar Community API** — Not licensed for commercial products/services. [API](https://bazaar.abuse.ch/api/)

## Known Coverage Gaps
- Retiring AbuseIPDB Free leaves no free commercially permitted IP abuse-reputation provider. IPinfo Lite supplies ASN/country context only and must **not** be displayed as an abuse score.
- CIRCL Hashlookup supplies known-file dataset presence, not malware detection.
- RDAP supplies registration facts, not domain reputation.
- EPSS and NVD provide vulnerability context, not IOC reputation.
