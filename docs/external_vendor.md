# ThreatSuite — External Vendor APIs and Intelligence Sources

**Document:** `external_vendor.md`  
**Product:** ThreatSuite — Unified Security Investigation & Intelligence Platform  
**Research review date:** 1 December 2026  
**Primary modules:** EnvelopeX, LogSleuth, IOCVault, URLScope, DNSScope  
**Integration model:** Optional, server-side provider adapters; local analysis must continue when a provider is unavailable.

---

## 1. Purpose and integration principles

ThreatSuite is designed as a self-hosted investigation platform. External services should enrich analyst decisions; they must not become mandatory dependencies for parsing, evidence integrity, local IOC storage, case management, correlation, or reporting.

This document identifies APIs and public data sources that offer a free access path as of the review date. **Free access does not mean unlimited use, commercial permission, guaranteed uptime, or permission to upload organizational evidence.** Each provider's current terms, attribution requirements, data-retention rules, and quotas must be checked again before a production release.

### Non-negotiable rules

1. **Local-first:** Parse uploaded email and logs locally. Do not send `.eml` files, raw logs, attachments, case reports, or full evidence bundles to third parties automatically.
2. **Indicator-only enrichment:** Prefer querying a single IP, domain, URL, or hash rather than uploading original source material.
3. **Explicit external action:** The analyst must know which provider will receive which value and what visibility mode applies before a submission or scan.
4. **Public by exception:** Do not make public URL/file submission the default. Do not submit secrets, credentials, internal hostnames, private URLs, session tokens, or personally identifying data.
5. **Provenance:** Preserve provider, query time, response time, provider result, provider data age, and terms/visibility context.
6. **No provider-driven verdict:** A provider score or listing is one evidence source. It must not silently overwrite the analyst's severity, confidence, or disposition.
7. **Rate-limit compliance:** Respect quotas, response headers, `Retry-After`, and provider-specific request intervals. Do not rotate identities or API keys to bypass limits.
8. **Failure isolation:** Provider timeout, quota exhaustion, or API outage must not fail local investigation workflows.
9. **Tenant isolation:** Store credentials and results within the organization configuration and scope all lookups/results to the active tenant.
10. **License review:** A provider marked free or community-accessible is not automatically approved for a commercial product or service.

---

## 2. Recommended integration shortlist

The `Recommended phase` column is a project implementation recommendation, not a vendor endorsement.

| Provider / source | Best fit | Data / service | Free access path and notable constraints | Recommendation |
|---|---|---|---|---|
| [Google Public DNS DoH](https://developers.google.com/speed/public-dns/docs/doh/json) | DNSScope | DNS answers for A, AAAA, MX, NS, TXT and other RR types; DNSSEC response metadata | Public resolver JSON API; no API key in the documented JSON query flow. Queries leave the local resolver environment. | Phase 1, optional resolver |
| [Cloudflare 1.1.1.1 DoH](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/) | DNSScope | DNS-over-HTTPS JSON answers | Public resolver endpoint; JSON response format is provider-specific and not a formal RFC. | Phase 1, optional resolver |
| [AbuseIPDB](https://www.abuseipdb.com/) | LogSleuth, IOCVault | IP abuse reputation and report context | Free Individual plan currently lists 1,000 IP checks/reports per day and 100 block checks per day; endpoint limits differ. | Phase 1, IP lookup |
| [PhishTank](https://phishtank.org/) | EnvelopeX, URLScope, IOCVault | URL phishing status | Free registered API key; hourly request limits. FAQ explicitly allows commercial and non-commercial API use. | Phase 1, URL lookup |
| [URLhaus](https://urlhaus.abuse.ch/) | URLScope, IOCVault | Malware-distribution URL intelligence and URL/host feeds | Free Community API under abuse.ch fair-use rules for not-for-profit use; Auth-Key required. Commercial use requires separate eligibility/paid review and is not a default free entitlement. | Phase 1/2 after terms review |
| [ThreatFox](https://threatfox.abuse.ch/) | IOCVault, LogSleuth, EnvelopeX | IOC and malware-family associations | Free Community API under abuse.ch fair-use rules for not-for-profit use; Auth-Key required. Commercial use requires separate eligibility/paid review and is not a default free entitlement. IOCs older than six months expire from API/feed access. | Phase 1/2 after terms review |
| [MalwareBazaar](https://bazaar.abuse.ch/) | EnvelopeX, IOCVault | Malware metadata by file hash | Free Community API under abuse.ch fair-use rules for not-for-profit use; Auth-Key required. Commercial use requires separate eligibility/paid review and is not a default free entitlement. | Phase 2, hash metadata only |
| [IPinfo Lite](https://ipinfo.io/lite) | LogSleuth, DNSScope | Country-level IP geolocation and basic ASN data | Current free plan offers unlimited authenticated API requests for country-level and basic ASN fields; advanced data is not included. | Phase 1, IP context |
| [urlscan.io](https://urlscan.io/) | URLScope, EnvelopeX | Browser-based site scan, redirects, page resources, screenshots, domain/IP context | Free API-only plan has daily quotas. Public, unlisted, and private visibility modes have different exposure levels. | Phase 2, analyst-triggered only |
| [AlienVault OTX](https://otx.alienvault.com/) | IOCVault | Threat-intelligence pulses and IOC context | Account/API-key-based access; current account quota should be verified before setting sync schedules. | Phase 2, optional feed |
| [GreyNoise Community](https://www.greynoise.io/) | LogSleuth, IOCVault | Internet scanner/noise context for an IP | Free tier currently offers up to 50 lookups per week to qualifying accounts using a business email; free-mail addresses do not receive API-key access. | Phase 2, low-volume lookup |
| [ICANN RDAP](https://www.icann.org/rdap/) | URLScope, DNSScope | Domain registration data and registrar/registry metadata | Public RDAP services; response fields and access policies vary by registry/registrar. WHOIS availability has changed for gTLDs. | Phase 2, domain context |
| [FIRST EPSS](https://www.first.org/epss/) | Future vulnerability context | Daily probability score for CVEs being exploited in the wild | Public dataset/API access; relevant only after ThreatSuite adds CVE/vulnerability records. | Future extension |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Future vulnerability context | Catalog of vulnerabilities known to be exploited | Public JSON/CSV catalog; requires CVE data model and product/service context mapping. | Future extension |
| [MITRE ATT&CK TAXII 2.1](https://attack-taxii.mitre.org/) | Future TTP mapping | STIX/TAXII knowledge base for tactics, techniques, groups, software, and mitigations | Public TAXII service; hosted endpoint is rate-limited to 50 requests per 10-minute period per source IP. | Future extension |

**Interpretation:** The initial ThreatSuite schema focuses on IPs, domains, URLs, email addresses, and file hashes. EPSS and CISA KEV are vulnerability-context sources rather than direct IOC reputation feeds. MITRE ATT&CK adds behavior/TTP context, not a verdict about an IP or URL. Those sources should not be presented as interchangeable with AbuseIPDB, PhishTank, URLhaus, or ThreatFox.

---

## 3. Provider details and implementation notes

## 3.1 AbuseIPDB — IP reputation

**Official resources:** [Website](https://www.abuseipdb.com/) · [Pricing](https://www.abuseipdb.com/pricing) · [API v2 documentation](https://docs.abuseipdb.com/)

**ThreatSuite use cases**
- LogSleuth: enrich source IPs from SSH/authentication, web server, firewall, or other supported text logs.
- IOCVault: display abuse confidence, last-reported time, report categories, and provider observation metadata when supplied.
- Correlations: attach the lookup result to the specific IP sighting and case.

**Access and limits**
- The current Individual free plan lists **1,000 IP Checks & Reports per day** and **100 Block Checks per day**.
- The plan comparison also shows endpoint-specific limits, including five bulk-report requests and five basic-blacklist requests per day.
- Do not assume one global quota applies to every endpoint. Implement endpoint-aware counters and read the API's rate-limit response headers.

**Integration design**
- Start with the IP check endpoint; do not build blocklist download or automatic reporting into the first release.
- Send only a normalized public IP address. Do not query RFC1918, loopback, link-local, documentation, multicast, or organization-internal addresses.
- Display provider confidence/report counts as provider data, not as ThreatSuite severity.
- Cache responses with a configurable expiry and show `Fetched at` and `Stale` status.
- API key remains server-side; it must never be sent to browser JavaScript.

**Limitations**
- Abuse reports may be incomplete, old, noisy, or affected by shared hosting/NAT. A high report count does not prove the user's local host is compromised.
- Review the [current terms](https://www.abuseipdb.com/terms) before embedding the API in a commercial distribution.

## 3.2 URLhaus — malware-distribution URLs

**Official resources:** [Community API](https://urlhaus.abuse.ch/api) · [URLhaus](https://urlhaus.abuse.ch/)

**ThreatSuite use cases**
- URLScope: lookup a submitted URL or host against known malware-distribution intelligence.
- IOCVault: periodically ingest permitted URL/host intelligence into a source-tagged feed.
- EnvelopeX: enrich extracted URLs only after the analyst chooses the lookup action, unless the organization explicitly configures a local feed sync.

**Access and constraints**
- The Community API requires an Auth-Key. The current abuse.ch Terms of Use (last updated 21 October 2026) state that free access is subject to fair-use principles for not-for-profit purposes.
- Commercial/for-profit use may require a paid subscription. The current commercial-user pathway requires a six-month paid subscription followed by a discretionary commercial review to assess continued access. Do not treat the Community API as a free entitlement for a commercial ThreatSuite product.
- Database dumps are generated every five minutes; do not fetch more frequently than that.

**Integration design**
- Use an adapter for exact URL lookup and/or authorized bulk feed ingestion.
- Preserve URLhaus ID, threat/status fields, first-seen/last-seen values, tags, reference URLs, and fetched timestamp when included in responses.
- For feed sync, store cursor/checkpoint, last successful run, row count, and checksum so the same feed is not repeatedly ingested as new data.
- Do not submit a suspicious URL to URLhaus from ThreatSuite automatically. Community submissions are a separate data-contribution action and need an explicit analyst workflow.

**Limitations**
- An entry indicates that URLhaus has intelligence associating the URL with malware distribution; it does not prove that every visit, host, or downstream file is malicious at the time of investigation.
- URL status changes. Retain source timestamp and re-check before relying on stale results.

## 3.3 ThreatFox — IOC intelligence

**Official resources:** [Community API](https://threatfox.abuse.ch/api/) · [ThreatFox](https://threatfox.abuse.ch/)

**ThreatSuite use cases**
- IOCVault: search IPs, domains, URLs, and hashes; preserve malware family and threat-type context where returned.
- EnvelopeX and LogSleuth: enrich extracted indicators after local parsing.
- Correlation: identify an indicator already associated with a known malware/C2 family, while keeping local sightings distinct from provider records.

**Access and constraints**
- The Community API requires an Auth-Key. The current abuse.ch Terms of Use (last updated 21 October 2026) limit free access to not-for-profit use under fair-use and query-volume rules.
- Commercial/for-profit use may require a paid subscription; the current commercial-user pathway requires six months of paid subscription followed by a discretionary review.
- Since **1 May 2025**, IOCs older than six months are expired from ThreatFox API and data-export results. Expired records remain visible/searchable in the UI but are not exposed via API/feed.

**Integration design**
- Use POST requests to the published API endpoint and follow the current documented query selectors.
- Preserve ThreatFox IOC ID, IOC type, threat type, malware family, confidence/quality metadata if provided, reference, timestamps, and expiry information.
- Treat a missing result as `No match found in current ThreatFox dataset`, not as benign.
- Use the provider's feed/API for intelligence lookup; never use it as the sole source for an automatic block or final severity.

**Limitations**
- The six-month expiry model reduces stale infrastructure but means ThreatFox is not a historical IOC archive. ThreatSuite must retain its own lawful historical sightings and provider snapshots.
- Review fair-use terms before commercial distribution.

## 3.4 MalwareBazaar — file-hash metadata

**Official resources:** [Community API](https://bazaar.abuse.ch/api/) · [MalwareBazaar](https://bazaar.abuse.ch/)

**ThreatSuite use cases**
- EnvelopeX: query an attachment SHA-256 or MD5 hash without uploading the attachment.
- IOCVault: display whether a known hash is associated with MalwareBazaar metadata, malware family/signature, file type, and reference information if returned.

**Access and constraints**
- The Community API requires an Auth-Key. The current abuse.ch Terms of Use (last updated 21 October 2026) limit free access to not-for-profit use under fair-use and query-volume rules.
- Commercial/for-profit use may require a paid subscription; the current commercial-user pathway requires six months of paid subscription followed by a discretionary review.
- The API supports hash lookups but also exposes sample submission and download operations. Those powerful operations must not be enabled in the first ThreatSuite integration.

**Integration design**
- Allow only metadata lookup by hash in the initial release (`get_info` workflow in the provider documentation).
- Never download samples into the ThreatSuite web application or automatically upload user attachments.
- Keep malware sample handling outside the project scope unless a separately isolated, controlled malware-analysis environment is designed and approved.
- Store provider result timestamp, hash searched, returned signature/family, references, and query outcome.

**Limitations**
- Hash absence does not establish that a file is safe; new, private, or unsubmitted samples may not be listed.
- MalwareBazaar submission policy is aimed at confirmed/vetted malware samples, not arbitrary suspicious files. ThreatSuite should not provide one-click sample submission.

## 3.5 PhishTank — phishing URL verification

**Official resources:** [API information](https://phishtank.org/api_info.php) · [FAQ](https://www.phishtank.org/faq.php)

**ThreatSuite use cases**
- URLScope: check whether a URL is present in PhishTank's phishing database.
- EnvelopeX: look up extracted email URLs as an analyst-requested action.
- IOCVault: preserve PhishTank status, phishing ID, verification state, and source timestamp where available.

**Access and limits**
- Free registration and an application key are available.
- The documented endpoint accepts HTTP POST at `https://checkurl.phishtank.com/checkurl/`.
- API requests are rate-limited per hour. Responses include `X-Request-Limit-Interval`, `X-Request-Limit`, and `X-Request-Count` headers; HTTP 509 is used for over-limit behavior.
- The PhishTank FAQ states that API usage is permitted for both commercial and non-commercial uses.

**Integration design**
- Use a descriptive User-Agent identifying ThreatSuite and the deploying organization where appropriate.
- Send the URL only when the analyst initiates the lookup or policy explicitly allows indicator-only enrichment.
- Follow hourly rate headers and stop requests when the quota is exhausted.
- Display the returned database status with its provider timestamp and status text. Do not equate an unlisted URL with safe.

**Limitations**
- PhishTank is a community-verified phishing database; newly created phishing pages may not yet be present.
- Respect its acceptable-use rules and revalidate status before using it in an operational block decision.

## 3.6 Google Public DNS — DNS-over-HTTPS JSON

**Official resources:** [JSON API documentation](https://developers.google.com/speed/public-dns/docs/doh/json) · [DoH documentation](https://developers.google.com/speed/public-dns/docs/doh)

**ThreatSuite use cases**
- DNSScope: resolve A, AAAA, MX, NS, TXT, CNAME, and other supported record types.
- Domain pivots: obtain an independent resolver view for a domain extracted from an email or log.
- DNSSEC display: show resolver response indicators such as the authenticated-data (`AD`) bit where available.

**API shape**
- JSON endpoint: `https://dns.google/resolve?name=example.com&type=A`
- Requests use HTTPS GET and standard DNS record type parameters.
- The documented JSON endpoint does not require a provider API key.

**Privacy and operational notes**
- A DNS query reveals the queried name to the external recursive resolver. Internal-only names and sensitive organization domains should use the organization's configured resolver unless an administrator explicitly enables an external resolver.
- Google documents the `edns_client_subnet=0.0.0.0/0` option to avoid sending a client subnet for geographic accuracy.
- Store resolver name, query type, timestamp, response status, answer data, TTL, and DNSSEC-related metadata.
- DNS results are time-dependent and resolver-dependent; do not represent a recursive resolver answer as a direct authoritative zone transfer.

## 3.7 Cloudflare 1.1.1.1 — DNS-over-HTTPS JSON

**Official resource:** [Using JSON](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/)

**ThreatSuite use cases**
- Alternative resolver for DNSScope.
- Resolver comparison when an analyst needs to investigate differences between recursive answers.

**API shape**
- Endpoint: `https://cloudflare-dns.com/dns-query?name=example.com&type=A`
- Include `Accept: application/dns-json`.
- The documented JSON endpoint follows a similar schema to Google Public DNS.

**Important limitation**
- Cloudflare states that the JSON DoH format does not have a formal IETF RFC and that provider behavior may differ. For critical/portable DNS client functionality, prefer DNS wire format as specified by RFC 8484 and build a normalized internal response schema.

**Integration design**
- Use the same resolver adapter contract as Google Public DNS.
- Keep resolver identity visible in result tables and exports.
- Allow administrators to disable public resolvers independently of local system resolution.

## 3.8 IPinfo Lite — IP country and ASN context

**Official resources:** [IPinfo Lite](https://ipinfo.io/lite) · [Free usage limits](https://support.ipinfo.io/hc/en-us/articles/30792535492626-What-Is-the-Usage-Limit-for-the-Free-Plan)

**ThreatSuite use cases**
- LogSleuth: add country and basic ASN information to public source IPs.
- DNSScope: add broad network ownership context to resolved IPs.
- IOCVault: preserve provider metadata as enrichment, not as a threat classification.

**Free plan as reviewed**
- IPinfo's June 8, 2026 help article states that IPinfo Lite offers unlimited authenticated API requests for country-level geolocation and basic ASN data.
- City-level geolocation, privacy detection (VPN/proxy), mobile carrier data, and other advanced fields are not included in Lite.

**Integration design**
- Use a server-side token; never expose it in frontend code.
- Query only valid public IP addresses.
- Render country/ASN as network context, not proof of attacker location or user identity.
- Include provider and fetched-at fields in the enrichment record.

## 3.9 urlscan.io — active website scan and URL intelligence

**Official resources:** [Documentation](https://docs.urlscan.io/) · [Quickstart](https://docs.urlscan.io/guides/quickstart) · [Rate limits](https://docs.urlscan.io/pages/api-rate-limits) · [Visibility](https://docs.urlscan.io/pages/visibility) · [Pricing](https://urlscan.io/pricing/)

**ThreatSuite use cases**
- URLScope: submit a suspicious URL for a remote browser scan when the analyst intentionally requests it.
- EnvelopeX: provide a pivot for extracted links.
- Result retrieval: display scan status, observed domains/IPs, redirects, page metadata, and screenshots where provided.

**Free API quotas currently shown on the pricing page**

| Operation / visibility | Current free API-only daily quota shown |
|---|---:|
| Private scans | 50 |
| Unlisted scans | 1,000 |
| Public scans | 5,000 |
| Search requests | 1,000 |
| Result requests | 10,000 |

Quotas are subject to change and may also be constrained by rate limits at minute/hour/day levels. Read the provider's current rate-limit documentation and response headers at runtime; do not hard-code these numbers as permanent entitlements.

**Visibility is a security control**
- **Public:** Visible to anyone using urlscan.io.
- **Unlisted:** Not visible to the general public, but visible to the submitter and urlscan Pro users. Do not treat this as confidential/private.
- **Private:** Visible only to the submitter under the provider's stated model and subject to scan retention behavior.

**ThreatSuite policy**
- Do not automatically submit URLs during email parsing.
- Default the workbench to local passive analysis. Require a separate `Submit to urlscan.io` action.
- Make visibility explicit at confirmation time and include the visibility field on every API submission. The provider's quickstart example explicitly sets `visibility: public`; never rely on an omitted field being private. If the deployment is configured to handle sensitive URLs, block Public and Unlisted by default; allow Private only after organization policy approval.
- Warn the analyst that credentials, tokens, unique query parameters, internal hostnames, and customer identifiers in a URL may be exposed to the provider.
- Never submit intranet URLs, localhost destinations, signed URLs, password-reset links, internal dashboards, or URLs containing secrets.
- Fetch results asynchronously and poll within provider limits; do not hold an interactive PHP request open for the scan lifecycle.

**Limitations**
- A remote browser scan is active third-party interaction with the destination, not a purely passive parse. It may trigger the target site, follow links, or alter server-side logs.
- Scanning the URL does not authorize ThreatSuite to interact with systems beyond the defined scope of the investigation.

## 3.10 AlienVault OTX — community threat-intelligence pulses

**Official resources:** [OTX](https://otx.alienvault.com/) · [API documentation](https://otx.alienvault.com/api)

**ThreatSuite use cases**
- IOCVault: enrich IP/domain/URL/hash records with OTX pulse context where the API returns matching indicators.
- Correlation: show pulse name, source, tags, references, and observation time alongside local sightings.

**Access and implementation notes**
- OTX API access uses an account/API key; the integration must store the key server-side.
- OTX provides API and threat-intelligence sharing functionality. Do not assume a fixed universal quota from a generic API overview; confirm the current account quota, endpoint policy, and terms before scheduling bulk sync.
- Build query-by-indicator first. Add feed/pulse synchronization only after request quotas, paging, update semantics, and data licensing are confirmed.

**Limitations**
- Pulse quality and scope vary by contributor. Preserve source and confidence context and do not treat pulse membership as a conclusive malicious verdict.

## 3.11 GreyNoise Community — scanner/noise context

**Official resource:** [Using the GreyNoise Community API](https://docs.greynoise.io/docs/using-the-greynoise-community-api)

**ThreatSuite use cases**
- LogSleuth: determine whether a public IP has recently been observed scanning the Internet.
- IOCVault: add GreyNoise `noise`/`riot` context where returned.

**Free tier constraints currently documented**
- The Community API is available to unauthenticated users with a limited number of lookups per day.
- Free-tier users with a qualifying business email can receive API access for up to **50 lookups per week**.
- Accounts created with free email providers such as Gmail, Hotmail, ProtonMail, or iCloud do not receive API-key-level access under the documented policy.

**Integration design**
- Treat it as a scarce, low-volume analyst enrichment, not a high-volume automatic lookup for every log line.
- Add a per-user/per-organization budget and queue lookups only after IP deduplication.
- A `noise` result indicates recent scanning observations within the provider's definition; it is not proof that the IP attacked this organization.

## 3.12 ICANN RDAP — domain registration data

**Official resources:** [RDAP overview](https://www.icann.org/rdap/) · [Information for RDAP users](https://www.icann.org/en/contracted-parties/registry-operators/registration-data-access-protocol/information-for-rdap-users-31-08-2018-en)

**ThreatSuite use cases**
- URLScope: query domain registration metadata such as registrar, registration/expiration dates, status, nameservers, and events where published.
- DNSScope: show registration context next to DNS infrastructure observations.

**Implementation notes**
- RDAP is the standardized successor to WHOIS and returns structured registration data.
- All gTLD registries and registrars are required to provide RDAP under the gTLD RDAP profile. Since 28 January 2025, they are no longer required to provide WHOIS services, with exceptions including `.com`, `.name`, and `.post`.
- Use RDAP bootstrap/domain discovery rather than assuming a single registrar endpoint for every TLD.
- Handle `404`, redacted fields, rate limits, partial responses, and registry-specific behavior.

**Limitations**
- Registrant contact data may be redacted or unavailable due to privacy policies and applicable law.
- A recently created domain is a risk signal, not proof of malicious intent.

---

## 4. Future context sources (not initial IOC enrichment)

## 4.1 FIRST EPSS — CVE exploitation probability

**Official resources:** [EPSS data](https://www.first.org/epss/data.html) · [EPSS API](https://api.first.org/epss/)

EPSS provides a daily probability estimate that a published CVE will be exploited in the wild over the following 30 days. It is not an IP/domain/URL/file-hash reputation source.

**When useful:** If a future ThreatSuite extension ingests asset inventory, scanner findings, or CVE identifiers, EPSS can help prioritize vulnerability remediation. It should not be added to IOCVault until the data model has a separate CVE/vulnerability entity.

**Integration path:** Use the published API for targeted lookups and/or the daily bulk data file for batch updates. Store the score date and model/data version, and never conflate EPSS probability with CVSS severity.

## 4.2 CISA Known Exploited Vulnerabilities (KEV)

**Official resources:** [KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [JSON feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) · [CISA KEV data repository](https://github.com/cisagov/kev-data)

KEV identifies CVEs known to have been exploited in the wild. It becomes useful when ThreatSuite has a CVE/vulnerability module or asset inventory linkage. It is not an IOC reputation database.

**Implementation path:** Periodically retrieve the official structured catalog, record feed retrieval time and schema version, and correlate CVEs to organization asset/vulnerability records. Do not assign a device or product exposure based solely on the presence of a CVE in KEV; verify the affected product/version and asset evidence.

## 4.3 MITRE ATT&CK TAXII 2.1 — TTP knowledge

**Official resources:** [ATT&CK TAXII server](https://attack-taxii.mitre.org/taxii2/) · [TAXII usage guide](https://github.com/mitre-attack/attack-workbench-taxii-server/blob/main/docs/USAGE.md) · [ATT&CK](https://attack.mitre.org/)

Use ATT&CK to map analyst-observed behavior to tactics and techniques, not to assert that an IOC is malicious. The hosted TAXII service is rate-limited to **50 requests per 10-minute period per source IP**; its usage guide recommends retrieving STIX/JSON bundles if more frequent access is needed.

**Implementation path:** Pin the ATT&CK release used for a case/report, sync STIX collections on a controlled schedule, cache objects locally, and map detections to techniques with analyst review. Do not fetch the entire knowledge base on every case open.

---

## 5. APIs not recommended as default free integrations

These sources may be useful in personal/non-commercial experimentation, but their free terms do not fit a product intended for organizational or commercial use without further licensing.

### 5.1 VirusTotal Public API

**Official documentation:** [Public vs Premium API](https://docs.virustotal.com/reference/public-vs-premium-api)

- Public API is free for registered community users.
- Current documented limits: **4 requests per minute and 500 requests per day**.
- The documentation expressly states that the Public API must not be used in commercial products or services and must not be used in business workflows that do not contribute new files.

**Decision:** Do not make the VirusTotal Public API a built-in production feature or depend on it for a commercial ThreatSuite deployment. A paid/licensed integration can be evaluated separately. Do not interpret a user's individual community account as permission for a business product to use the Public API.

### 5.2 Google Safe Browsing API

**Official documentation:** [Appropriate Usage](https://developers.google.com/safe-browsing/reference/Appropriate.Usage)

- The Safe Browsing API is free of charge but its permitted use is **non-commercial only**.
- Google's guidance directs commercial-purpose solutions to Web Risk.
- Current quota is allocated through the Google Developer Console; do not hard-code a default daily quota as though it applied universally.

**Decision:** Do not include Safe Browsing as a free commercial ThreatSuite integration. Consider the paid Web Risk offering only after legal, cost, data-processing, and product requirements are reviewed.

---

## 6. Recommended ThreatSuite rollout

### Phase 1 — Core low-friction enrichment

| Integration | Initial capability | Why first |
|---|---|---|
| Google Public DNS DoH | DNSScope record resolution | Simple API shape; no API key for documented JSON query path; directly supports DNS requirements |
| Cloudflare DoH | Secondary DNSScope resolver | Enables resolver comparison and a second implementation path |
| AbuseIPDB | On-demand public IP check | Directly supports LogSleuth and IOCVault; documented free allocation |
| PhishTank | On-demand URL verification | Strong EnvelopeX/URLScope fit; commercial/non-commercial use explicitly allowed in FAQ |
| IPinfo Lite | Country/basic ASN enrichment | Provides basic IP context with no daily/monthly request cap stated for authenticated Lite calls |

Before activating AbuseIPDB in a distributed commercial product, confirm the terms and plan eligibility. For PhishTank and IPinfo, retain the provider-specific restrictions and attribution policy in the adapter metadata.

### Phase 2 — Community feeds and active scans

- URLhaus, ThreatFox, and MalwareBazaar after reviewing abuse.ch fair-use/commercial API conditions.
- urlscan.io behind an explicit analyst submission workflow with safe visibility settings.
- OTX for pulse-based context after verifying account quotas and terms.
- GreyNoise Community only for deduplicated, low-volume IP lookups and qualifying accounts.
- RDAP for registration-context lookups.

### Phase 3 — Vulnerability and TTP intelligence

- EPSS and CISA KEV only after CVE/vulnerability records and asset mappings exist.
- MITRE ATT&CK TAXII for release-pinned STIX/TTP mapping.

### Do not implement in the first release

- VirusTotal Public API as a product feature.
- Google Safe Browsing as a commercial free integration.
- Automatic upload of raw `.eml`, log, attachment, or report data to any external provider.
- Malware sample downloads/submissions from MalwareBazaar.
- Automatic submission of suspicious URLs to URLhaus or urlscan.io.
- Automatic blocking, remediation, takedown, or reporting actions based only on a provider result.

---

## 7. Provider adapter architecture

Do not call external APIs directly from PHP controllers or workbench page code. Implement a shared provider service with independent adapters.

### 7.1 Logical flow

```text
Workbench (EnvelopeX / LogSleuth / IOCVault / URLScope / DNSScope)
        |
        v
Analyst Action + Permission Check + Data Disclosure
        |
        v
Enrichment Service (policy, tenant config, dedupe, cache)
        |
        +--> Provider Adapter: AbuseIPDB
        +--> Provider Adapter: PhishTank
        +--> Provider Adapter: URLhaus / ThreatFox / MalwareBazaar
        +--> Provider Adapter: DNS Resolver / IPinfo / urlscan / OTX / etc.
        |
        v
Normalized Enrichment Result + Raw Response Reference
        |
        v
IOC Sighting / Case Timeline / Audit Log / Correlation Engine
```

### 7.2 Adapter contract

Each adapter should expose a common internal interface, conceptually:

- `providerKey()` — stable internal provider ID.
- `supportedIndicatorTypes()` — IP, domain, URL, file hash, DNS name, CVE, or TTP.
- `capabilities()` — lookup, feed sync, scan submission, result retrieval.
- `validateConfiguration()` — verify endpoint/key and tenant configuration.
- `lookup(indicator, context)` — perform a single normalized lookup.
- `sync(cursor, context)` — optional paginated/delta feed ingestion.
- `healthCheck()` — minimal, non-sensitive connectivity check.
- `normalizeResponse(response)` — map vendor result to ThreatSuite's normalized schema.
- `quotaState(responseHeaders)` — extract rate and quota metadata where available.

Provider adapters must not directly change IOC severity, case severity, user access, or case status.

### 7.3 Normalized enrichment result

Recommended fields:

| Field | Purpose |
|---|---|
| `enrichment_id` | ThreatSuite record ID |
| `organization_id` | Tenant scope |
| `provider_key` | Stable provider identifier |
| `indicator_type` | IP/domain/URL/email/file hash/etc. |
| `indicator_normalized` | Value sent to provider after safe normalization |
| `query_type` | Check, search, feed sync, DNS resolve, URL scan, etc. |
| `provider_result` | Provider's original verdict/status, not ThreatSuite's verdict |
| `provider_confidence` | Provider-supplied confidence if available |
| `provider_reference` | Provider record/pulse/scan ID |
| `response_summary` | Normalized safe summary for UI |
| `raw_response_ref` | Protected internal pointer or response hash, not browser-exposed raw blob |
| `requested_by` | User/system actor |
| `requested_at` | Query start timestamp |
| `completed_at` | Query completion timestamp |
| `fetched_at` | Provider data timestamp if supplied |
| `expires_at` | Cache expiry policy timestamp |
| `visibility` | Public/unlisted/private/not-applicable |
| `quota_remaining` | Remaining quota if provider exposes it |
| `status` | Success, no-match, partial, rate-limited, timeout, error |
| `terms_profile` | Versioned internal usage policy classification |

### 7.4 Quota and retry strategy

- Keep per-provider and per-endpoint rate-limit configuration.
- Parse provider response headers; where available support `Retry-After` and the provider's remaining-quota headers.
- Use bounded exponential backoff with jitter for transient failures only.
- Do not retry authentication errors, invalid values, or policy-denied requests automatically.
- Add a circuit breaker to prevent provider outage from causing a request storm.
- Queue feed syncs and URL scans; do not block the analyst's page request while a remote scan runs.
- De-duplicate identical lookups by organization, provider, indicator, and freshness window.
- Apply per-organization budgets to shared/free API keys. Do not let one tenant exhaust a key used by all tenants without an explicit quota policy.
- Never bypass limits through key rotation, multiple accounts, or parallelized requests.

### 7.5 Cache policy

Caching must be configurable by provider and result type. There is no single correct TTL for all threat data.

- DNS responses: respect observed TTL and store resolver/time metadata.
- URL reputation: use a short configurable freshness window; provider status can change.
- IP abuse reputation: use a configurable window; show last checked time and stale state.
- Static reference datasets (e.g., ATT&CK releases, KEV snapshots): version by release/feed timestamp.
- Expired or stale data remains visible as historical enrichment but must not appear current.

### 7.6 Error model

Normalize errors into:
- `AUTH_FAILED`
- `QUOTA_EXCEEDED`
- `RATE_LIMITED`
- `TIMEOUT`
- `PROVIDER_UNAVAILABLE`
- `INVALID_INDICATOR`
- `POLICY_BLOCKED`
- `PARTIAL_RESPONSE`
- `UNKNOWN_PROVIDER_ERROR`

Show the error class, safe message, timestamp, and retry availability. Never show stack traces, secret headers, or raw access tokens.

---

## 8. Privacy, security, and governance controls

### Data classification before provider call

| Data | Default external handling |
|---|---|
| Public IP address | Allow lookup if organization policy permits |
| Public domain | Allow lookup if organization policy permits |
| Public URL without embedded secrets | Analyst-triggered lookup; show provider visibility |
| URL with credentials/token/query secrets | Block external submission until redacted or explicitly approved under policy |
| Internal hostname/domain | Keep local by default; external lookup requires organization policy and explicit user action |
| Private/loopback/link-local IP | Do not send to public reputation services |
| Email address | Do not submit to third parties unless a dedicated provider supports it and organization policy explicitly allows it |
| File hash | Hash-only lookup may be allowed; never upload the underlying file by default |
| Raw `.eml`, logs, attachment, report | Never submit automatically; block generic provider submission |

### Secret and API-key management

- Store keys in environment variables or a dedicated encrypted secret store.
- Never commit keys to Git, place them in `.env.example`, or expose them to browser JavaScript.
- Encrypt persisted credentials at rest where database storage is unavoidable; keep encryption keys separate from the database.
- Restrict who can configure, rotate, test, or disable provider credentials.
- Mask credentials in administration UI and audit logs.
- Rotate credentials after suspected exposure and support immediate revocation.

### Outbound request protections

- Use HTTPS with certificate validation.
- Restrict outbound destinations to an administrator-approved provider allowlist where operationally feasible.
- Protect all server-side URL fetching against SSRF, redirects to private ranges, DNS rebinding, localhost, link-local/cloud metadata endpoints, non-HTTP schemes, and unexpected ports.
- Disable arbitrary proxy configuration from user input.
- Apply timeouts, response-size caps, redirect limits, and content-type validation.
- Never execute remote HTML, JavaScript, files, scripts, or downloaded malware in the ThreatSuite application process.

### Auditing requirements

For every external query, record:
- Actor (user or system job), organization, case if applicable.
- Provider and operation type.
- Indicator type and safely normalized indicator (consider hashing/redaction for sensitive values).
- Submission visibility or disclosure setting.
- Request/response timestamps, status, provider reference, and quota event where available.
- User confirmation or policy basis for any URL/file submission.

Do not store provider API keys, Authorization headers, cookies, or complete request secrets in audit records.

---

## 9. External provider administration UI

The External Providers page should contain:

| UI field | Behavior |
|---|---|
| Provider name | Fixed provider identity and icon |
| Enabled | Organization-level toggle with permission check |
| Supported data | IP, domain, URL, hash, DNS, CVE, or TTP |
| Credential status | `Not configured`, `Configured`, `Invalid`, or `Needs rotation`; never reveal full key |
| Terms classification | `Commercial review required`, `Non-commercial only`, `Community/fair use`, `Commercial use stated`, `Public protocol`, `Unknown—review required` |
| Capabilities | Lookup, feed sync, URL submission, hash lookup, DNS resolution |
| Visibility defaults | Explicitly display Public/Unlisted/Private where applicable |
| Rate/usage | Show documented/configured limits and observed usage if API provides it |
| Last activity | Last lookup, sync, success, and error timestamps |
| Test connection | Minimal safe request only; must not submit case evidence |

For providers with external submission capability, present a pre-submit confirmation:

- Provider name.
- Exact data category and a masked preview of the value.
- Visibility level and who can see the result.
- Whether the service may retain or share the submitted data.
- Explicit `Submit` and `Cancel` actions.

---

## 10. Implementation and release checklist

Before enabling a provider for an organization:

- [ ] Confirm current provider terms and commercial-use eligibility.
- [ ] Confirm current API endpoint, authentication scheme, quotas, and rate-limit response behavior.
- [ ] Record official documentation URL and review date in provider configuration/source docs.
- [ ] Decide supported indicator types and disallowed data categories.
- [ ] Configure credentials securely and test rotation/revocation.
- [ ] Implement timeout, retry, backoff, circuit breaker, cache, and quota telemetry.
- [ ] Implement normalized response schema and provenance fields.
- [ ] Ensure provider results do not silently overwrite analyst decisions.
- [ ] Add tenant isolation and permission checks for lookups, feed sync, configuration, and result views.
- [ ] Add external-query audit events.
- [ ] Test provider unavailable, rate-limited, invalid key, malformed response, and stale-cache cases.
- [ ] Verify that raw evidence is never sent without an explicit, policy-approved workflow.
- [ ] Verify the UI clearly communicates external sharing/visibility.

### Recommended acceptance tests

1. An EnvelopeX parse extracts URLs but does not submit them to any third-party provider automatically.
2. A URL containing `user:password@`, a token-like query parameter, or a signed access string is flagged before external submission.
3. urlscan public submissions cannot be made through the default workflow; the analyst must select and confirm a visibility mode.
4. A ThreatFox or URLhaus key is never exposed in HTML, JavaScript, logs, or audit metadata.
5. AbuseIPDB quota exhaustion results in a clear `Rate limited` or `Quota exceeded` state and does not fail LogSleuth parsing.
6. A provider returns no match: ThreatSuite records `No match`, not `Safe` or `Benign`.
7. A stale result remains available as historical context but displays its last-fetched timestamp and stale state.
8. A user from one organization cannot view another organization's provider credentials, usage, queries, or enrichment records.
9. An administrator can disable a provider; queued jobs stop safely and future lookups are blocked.
10. A feed sync is idempotent and records sync outcome, row count, and checkpoint.

---

## 11. Source links and review notes

The primary source of truth for each provider's quotas, schemas, and terms is its official documentation, not third-party tutorials or cached API examples. The following links were reviewed for this version:

| Provider | Official source |
|---|---|
| AbuseIPDB | [Pricing](https://www.abuseipdb.com/pricing), [API v2 docs](https://docs.abuseipdb.com/), [Terms](https://www.abuseipdb.com/terms) |
| URLhaus | [Community API](https://urlhaus.abuse.ch/api), [abuse.ch Terms of Use / fair-use principles](https://abuse.ch/terms-of-use/) |
| ThreatFox | [Community API](https://threatfox.abuse.ch/api/) |
| MalwareBazaar | [Community API](https://bazaar.abuse.ch/api/) |
| PhishTank | [API info](https://phishtank.org/api_info.php), [FAQ](https://www.phishtank.org/faq.php) |
| Google Public DNS | [DoH JSON API](https://developers.google.com/speed/public-dns/docs/doh/json), [DoH general documentation](https://developers.google.com/speed/public-dns/docs/doh) |
| Cloudflare DNS | [DoH JSON API](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/) |
| IPinfo | [IPinfo Lite](https://ipinfo.io/lite), [free plan limits](https://support.ipinfo.io/hc/en-us/articles/30792535492626-What-Is-the-Usage-Limit-for-the-Free-Plan) |
| urlscan.io | [Quickstart](https://docs.urlscan.io/guides/quickstart), [Rate limits](https://docs.urlscan.io/pages/api-rate-limits), [Visibility](https://docs.urlscan.io/pages/visibility), [Pricing](https://urlscan.io/pricing/) |
| AlienVault OTX | [OTX API](https://otx.alienvault.com/api) |
| GreyNoise | [Community API](https://docs.greynoise.io/docs/using-the-greynoise-community-api) |
| ICANN RDAP | [RDAP overview](https://www.icann.org/rdap/), [Information for users](https://www.icann.org/en/contracted-parties/registry-operators/registration-data-access-protocol/information-for-rdap-users-31-08-2018-en) |
| FIRST EPSS | [EPSS data](https://www.first.org/epss/data.html), [API](https://api.first.org/epss/) |
| CISA KEV | [Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [JSON feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) |
| MITRE ATT&CK | [TAXII server](https://attack-taxii.mitre.org/taxii2/), [TAXII usage guide](https://github.com/mitre-attack/attack-workbench-taxii-server/blob/main/docs/USAGE.md) |
| VirusTotal | [Public vs Premium API](https://docs.virustotal.com/reference/public-vs-premium-api) |
| Google Safe Browsing | [Appropriate Usage](https://developers.google.com/safe-browsing/reference/Appropriate.Usage) |

**Review requirement:** Re-check all quotas, API versions, fair-use rules, commercial permissions, and visibility behavior immediately before implementation and before each production release. Provider terms can change without a ThreatSuite code change. This document is a technical integration plan, not legal advice or a license grant.
