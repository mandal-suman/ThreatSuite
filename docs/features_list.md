# ThreatSuite — Complete Feature Requirements

**Product:** ThreatSuite — Unified Security Investigation & Intelligence Platform  
**Document:** `features_list.md`  
**Baseline:** ThreatSuite Milestone‑1 Project Report, Academic Year 2026–27  
**Architecture baseline:** PHP 8.x modular MVC, MySQL/InnoDB, PDO, HTML5/CSS3, Bootstrap 5, JavaScript/AJAX, quarantined evidence storage.

---

## 1. Product definition and scope

ThreatSuite is a self-hosted security investigation workbench combining five specialized tools:

1. **EnvelopeX** — phishing-email investigation.
2. **LogSleuth** — security-log investigation.
3. **IOCVault** — IOC repository and threat-intelligence enrichment.
4. **URLScope** — suspicious-URL investigation.
5. **DNSScope** — DNS and domain-infrastructure investigation.

Shared platform services provide organization management, authentication/authorization, user activity auditing, case management, evidence integrity, cross-module correlation, external intelligence enrichment, and reporting.

### Product goals

- Reduce analyst context switching by keeping related evidence and actions in one case workspace.
- Preserve integrity and provenance for uploaded artifacts and derived findings.
- Link email, log, IP, domain, URL, DNS, and file-hash observations across modules.
- Produce explainable findings rather than unexplained risk labels.
- Give administrators and security managers a searchable history of what users did in ThreatSuite.
- Keep sensitive evidence on the organization's own deployment unless an authorized user explicitly initiates an external lookup.
- Serve SOC analysts, incident responders, cybersecurity labs, and SME security teams. ThreatSuite is not a replacement for a full SIEM, EDR, SOAR, or malware detonation sandbox.

The Milestone‑1 report scopes static/passive analysis of `.eml` files, text logs, URLs, DNS records, and structured IOC records. Live malware detonation, kernel-level endpoint agents, and real-time packet capture remain out of scope.

### Requirement priority

| Priority | Meaning |
|---|---|
| **MUST** | Required for a secure and usable initial release. |
| **SHOULD** | Strongly recommended; may follow the core release if schedule is constrained. |
| **COULD** | Useful extension, not a release blocker. |

---

## 2. Platform-level requirements

These are shared services. Individual workbenches must consume them rather than implement separate versions.

## 2.1 Organization profile and tenant boundary

ThreatSuite should support a single-organization installation using the same data model as a multi-organization deployment. Multi-tenancy must not be enabled until isolation is enforced across database queries, files, exports, caches, and background jobs.

### Required features

- **ORG-01 — Organization creation (MUST):** An authorized platform administrator can create an organization profile.
- **ORG-02 — Organization identity (MUST):** Store organization name, unique slug/identifier, optional logo, contact email, optional website, timezone, locale, and creation/update timestamps.
- **ORG-03 — Organization status (MUST):** Support active, suspended, and archived states. A suspended organization cannot authenticate or perform operational actions.
- **ORG-04 — Organization ownership (MUST):** Every organization has at least one active Organization Administrator. Prevent removal/deactivation of its last active administrator.
- **ORG-05 — Data isolation (MUST):** Every organization-owned record has an `organization_id` or is accessible only through a tenant-scoped parent. Enforce organization scope server-side for reads, writes, search, exports, downloads, cache keys, and background jobs.
- **ORG-06 — Organization settings (MUST):** Configure timezone, evidence retention, audit retention, allowed file types, maximum upload size, and enabled external providers.
- **ORG-07 — Organization switcher (SHOULD):** Users belonging to multiple organizations can switch only among assigned organizations. Switching must update server-side tenant context.
- **ORG-08 — Profile history (SHOULD):** Record who changed organization settings, what changed, and when.

### Organization profile fields

| Field | Required | Notes |
|---|---:|---|
| Organization name | Yes | Display name. |
| Organization slug | Yes | Unique, URL-safe identifier. |
| Logo | No | Validate MIME type, dimensions, and size; store outside executable web paths. |
| Contact email | Yes | Administrative contact; not necessarily a login account. |
| Website | No | Display-only metadata; validate URL. |
| Timezone | Yes | Timestamps stored in UTC and rendered in this timezone. |
| Locale | No | Date/number formatting preference. |
| Status | Yes | Active, suspended, archived. |
| Evidence retention | Yes | Organization policy. |
| Audit retention | Yes | Organization policy, subject to legal/contractual requirements. |
| External providers | Yes | Enabled/disabled providers and permitted data classes. |

### Tenant-isolation rules

- Never trust an `organization_id` supplied by the browser. Resolve tenant scope from the authenticated user's server-side membership.
- Include organization scope in queries, uniqueness constraints, cache keys, job payloads, and file authorization.
- Never rely on opaque IDs alone to prevent cross-tenant access; authorize every object request.
- Test cross-tenant access to cases, artifacts, IOCs, correlations, reports, audit logs, users, and settings.
- Do not share provider keys or private provider-result caches across organizations. Reuse public intelligence only when provider terms permit it.

## 2.2 Authentication and account lifecycle

- **AUTH-01 — Login (MUST):** Authenticate by email/password over HTTPS.
- **AUTH-02 — Password storage (MUST):** Use PHP `password_hash()` with Argon2id where supported and appropriately configured; bcrypt is an acceptable fallback. Never store plaintext or reversible passwords.
- **AUTH-03 — Session protection (MUST):** Regenerate session IDs after login and privilege changes. Use `HttpOnly`, `Secure`, and appropriate `SameSite` cookies; enforce idle and absolute timeouts.
- **AUTH-04 — Logout (MUST):** Invalidate the server-side session and clear the cookie.
- **AUTH-05 — Password recovery (MUST):** Use single-use, time-limited reset tokens. Do not disclose whether an email account exists.
- **AUTH-06 — Invitation/registration (MUST):** Organization administrators invite users or approve registration. Public self-registration is disabled by default.
- **AUTH-07 — Account states (MUST):** Invited, active, disabled, locked.
- **AUTH-08 — Login throttling (MUST):** Apply progressive rate limits and account/IP controls for repeated failures; avoid permanent lockout that enables denial of service.
- **AUTH-09 — MFA (SHOULD):** Support TOTP MFA for administrators and SOC Leads first; allow organization-wide enforcement.
- **AUTH-10 — Password policy (SHOULD):** Require a sensible minimum length and block common/known-compromised passwords where practical.
- **AUTH-11 — Session inventory (SHOULD):** Let users/admins view active sessions and revoke them according to permission.
- **AUTH-12 — Deprovisioning (MUST):** Disabling a user revokes sessions and prevents new work. Historical audit entries remain attributed to the original account ID.

## 2.3 Roles and access controls (RBAC)

The Milestone‑1 report defines `admin`, `soc_lead`, and `analyst`. Retain these operational roles but separate deployment ownership from organization administration, and add a read-only Auditor role.

### Recommended roles

| Role | Scope | Responsibility |
|---|---|---|
| **Platform Owner / Super Administrator** | Deployment | Creates organizations, manages platform-wide configuration and emergency access. Not a routine analyst. |
| **Organization Administrator** | One organization | Manages organization profile, users, roles, provider settings, retention, and organization-wide audit visibility. |
| **SOC Lead / Security Manager** | One organization | Oversees cases, assigns analysts, reviews activity and findings, approves sensitive exports. |
| **Security Analyst** | Assigned organization/cases | Ingests evidence, investigates, manages IOCs within scope, runs approved enrichments, prepares reports. |
| **Auditor / Read-only Reviewer** | One organization | Reads permitted cases, evidence metadata, reports, and audit events; cannot alter records. |

### Permission model

Use granular permissions such as `organization.read`, `organization.update`, `users.invite`, `users.disable`, `roles.assign`, `cases.create`, `cases.assign`, `cases.update`, `cases.close`, `artifacts.upload`, `artifacts.view`, `artifacts.download`, `analysis.run`, `iocs.create`, `iocs.update`, `iocs.export`, `enrichment.run`, `reports.generate`, `reports.export`, `audit.read`, `audit.export`, and `settings.manage`.

### Baseline permission matrix

**Full** = allowed; **Scoped** = only assigned organization/cases and policy; **Read** = read-only; **No** = denied by default.

| Capability | Platform Owner | Org Admin | SOC Lead | Analyst | Auditor |
|---|---:|---:|---:|---:|---:|
| Create/suspend organization | Full | No | No | No | No |
| Edit organization profile | Scoped | Full | Read | No | No |
| Invite/disable users | Scoped | Full | Scoped | No | No |
| Assign roles | Scoped | Full | Case assignment only | No | No |
| View organization cases | Scoped | Full | Full | Scoped | Read |
| Create/analyze cases | No by default | Full | Full | Scoped | No |
| Assign/reassign case lead | No by default | Full | Full | No | No |
| Upload/view evidence | No by default | Full | Full | Scoped | Read metadata / policy-permitted |
| Download raw evidence | No by default | Policy-controlled | Policy-controlled | Scoped | No by default |
| Create/update IOC | No by default | Full | Full | Scoped | No |
| Run external enrichment | No by default | Configure/approve | Full | Policy-controlled | No |
| Generate/export report | No by default | Full | Full | Scoped | Read existing report |
| View audit/activity logs | Deployment-level only | Full | Full | Own activity only | Read if granted |
| Export audit logs | Deployment-level only | Full | Policy-controlled | No | No by default |
| Change provider settings | Deployment secrets only | Full | Read | No | No |

Role names do not replace permission checks. Deny by default and independently verify organization membership and case access on each protected operation.

## 2.4 User activity logging and audit trail

This is a first-class platform capability. Administrators and SOC Leads must be able to review a searchable history of how every employee uses ThreatSuite and which operational actions they perform.

### Required features

- **AUD-01 — Central audit service (MUST):** All modules send security-relevant events to one shared service.
- **AUD-02 — Actor attribution (MUST):** Record user ID, organization ID, effective role/permission context, and whether the action came from a human, scheduled job, or system service.
- **AUD-03 — Event context (MUST):** Record UTC time, source IP, user-agent, safe session reference, request/correlation ID, action, entity type/ID, result, and reason/error code where applicable.
- **AUD-04 — Change history (MUST):** For changes, store a redacted before/after diff. Never copy passwords, reset tokens, API keys, authorization headers, or full sensitive evidence into audit payloads.
- **AUD-05 — Investigation events (MUST):** Log case creation/opening/assignment/status changes; artifact upload/view/download; parser and analysis runs; IOC create/update/delete/suppression; external enrichment; correlation disposition; report generation/export; and evidence retention actions.
- **AUD-06 — Authentication events (MUST):** Log successful/failed login, logout, password reset request/completion, MFA enrollment/challenge, session revocation, account lock/disable, and role/permission change.
- **AUD-07 — Admin viewer (MUST):** Admins and SOC Leads can search by user, time range, event category, case, module, action, result, and source IP.
- **AUD-08 — User self-history (SHOULD):** Users can see their own recent account/operational activity.
- **AUD-09 — Export (SHOULD):** Authorized users can export filtered events as CSV/JSON. Each export creates an audit event.
- **AUD-10 — Tamper resistance (MUST):** No ordinary edit/delete operation for audit entries. Restrict DB privileges; consider append-only storage, hash chaining, or signed checkpoints.
- **AUD-11 — Retention (MUST):** Apply configured retention. Expiry must be controlled and recorded.
- **AUD-12 — Audit the audit viewer (MUST):** Viewing, searching, and exporting audit logs are themselves audited.
- **AUD-13 — Data minimization (MUST):** Store action and object reference, not unnecessary content. Mask secrets and sensitive URL query values.
- **AUD-14 — System activity (SHOULD):** Record feed imports, provider errors, failed jobs, parser exceptions, and integrity failures with system actor attribution.

### Minimum audit event schema

| Field | Purpose |
|---|---|
| `audit_event_id` | Unique event identifier. |
| `organization_id` | Tenant scope; null only for deployment-level event. |
| `actor_user_id` | Initiating user; null for system event. |
| `actor_type` | `user`, `system`, or `service`. |
| `actor_role_snapshot` | Role/permission context at event time. |
| `event_type` | Stable event category/code. |
| `action` | e.g. `artifact.download`, `case.assign`, `ioc.update`. |
| `entity_type`, `entity_id` | Affected object. |
| `case_id`, `artifact_id` | Related investigation context. |
| `occurred_at` | Server-generated UTC timestamp. |
| `source_ip`, `user_agent` | Source context under retention controls. |
| `request_id` | Connects events in one request/workflow. |
| `result` | `success`, `denied`, `failure`, or `partial`. |
| `change_summary` | Redacted structured summary. |
| `reason_code` | Machine-readable denial/failure reason. |

### Events administrators must be able to inspect

- Analyst signed in from a new IP address.
- Analyst opened a case or viewed/downloaded an evidence item.
- Analyst uploaded `suspicious.eml`; file size and SHA-256 recorded.
- EnvelopeX parsed the message and extracted URLs/IPs.
- Analyst queried PhishTank or AbuseIPDB for a specific normalized indicator.
- Analyst added an IOC, changed confidence, or marked it false positive.
- SOC Lead reassigned a case or changed severity.
- Analyst generated/exported a PDF report.
- Organization Administrator changed a provider setting, retention policy, or user's role.

## 2.5 Shared dashboard and navigation

- **CORE-01 (MUST):** Dashboard shows active case counts, severity distribution, tracked IOCs, recent correlations, recent findings, and report readiness.
- **CORE-02 (MUST):** Role-aware navigation displays only permitted modules/actions. Server-side authorization remains mandatory.
- **CORE-03 (SHOULD):** Global search across permitted cases, artifacts, IOCs, IPs, domains, URLs, hashes, and reports.
- **CORE-04 (SHOULD):** In-app notifications for assignments, important correlations, provider failure, and report completion.
- **CORE-05 (MUST):** Store time in UTC; render in configured timezone with timezone label where ambiguity exists.
- **CORE-06 (SHOULD):** Admin health view for database, storage, workers, and providers without disclosing secrets or stack traces.

---
## 3. Shared investigation and evidence services

## 3.1 Case Management

A case is the central investigation container. Every workbench artifact, derived IOC, correlation, note, and report should be linked to a case where applicable.

### Required features

- **CASE-01 (MUST):** Create a case with unique human-readable reference, title, summary, severity, status, lead analyst, creator, organization, and timestamps.
- **CASE-02 (MUST):** Preserve initial statuses `open`, `investigating`, and `closed`. Later extensions may add `contained`, `resolved`, or custom states.
- **CASE-03 (MUST):** Support `low`, `medium`, `high`, and `critical` severity with documented organization guidance.
- **CASE-04 (MUST):** SOC Leads/Admins assign or reassign a lead analyst and permitted collaborators.
- **CASE-05 (MUST):** Show a chronological timeline of notes, uploads, parser runs, IOC sightings, correlations, status/assignment changes, and reports.
- **CASE-06 (MUST):** Add timestamped, attributed notes. Edits preserve history or create an audit event and revised version.
- **CASE-07 (MUST):** Filter by reference, title, severity, status, lead analyst, date, module, and IOC.
- **CASE-08 (MUST):** Closing requires a closure summary and records actor/time. Reopening requires permission and is audited.
- **CASE-09 (SHOULD):** Link related cases while preserving each case's evidence chain.
- **CASE-10 (MUST):** Enforce organization and case-level access control on every request.

## 3.2 Evidence Vault and chain of custody

### Required features

- **EVD-01 (MUST):** Accept `.eml`, approved text/log formats, and permitted structured imports according to module policy.
- **EVD-02 (MUST):** Enforce upload size, extension, content/MIME validation, and organization allowlists. Never trust client-supplied MIME metadata.
- **EVD-03 (MUST):** Store raw evidence outside the public web root in a non-executable directory with least-privilege permissions.
- **EVD-04 (MUST):** Calculate SHA-256 during intake; persist digest, size, original filename as metadata, storage key, uploader, time, and parent case.
- **EVD-05 (MUST):** Recompute SHA-256 on retrieval/export or through scheduled integrity verification. Alert on mismatch.
- **EVD-06 (MUST):** Preserve original evidence as immutable. Store parsed results, previews, and analyst annotations as derived objects.
- **EVD-07 (MUST):** Authorize every view, download, retention, and file retrieval by organization, case, and permission.
- **EVD-08 (MUST):** Audit upload, view/preview, download, integrity verification, retention expiry, and privileged access.
- **EVD-09 (MUST):** Render untrusted content as escaped text/safe structured data. Never execute scripts, HTML, macros, attachments, or active content.
- **EVD-10 (SHOULD):** Support retention policy, case-level legal hold, and controlled expiry.
- **EVD-11 (SHOULD):** Detect duplicate files by SHA-256 while retaining case references according to policy.
- **EVD-12 (SHOULD):** Export an evidence manifest listing artifact IDs, hashes, sizes, ingestion times, uploader, and verification status.

For every artifact retain: artifact ID, organization ID, case ID, originating module, artifact type, original name, safe storage key, size, SHA-256, uploader, ingestion time, parser version, parsed-result version, access-event references, and integrity status. Never execute uploaded files or silently overwrite original evidence.

---

## 4. Workbench requirements

Each workbench has its own MVC module, controllers, validators, parser/analysis services, views, and tests. Authentication, tenant scope, evidence, audit, IOC normalization, correlation, and vendor adapters are shared services.

## 4.1 EnvelopeX — Phishing Email Investigation Workbench

**Purpose:** Inspect `.eml` files and raw headers to identify spoofing indicators, authentication failures, suspicious links, sender infrastructure, and attachment metadata.

### Required features

- **EX-01 (MUST):** Upload a single `.eml` into the Evidence Vault and associate it with a case.
- **EX-02 (MUST):** Paste raw headers for analysis with the same validation, audit, and retention controls.
- **EX-03 (MUST):** Parse RFC 5322-style headers and MIME structure without executing/rendering active content.
- **EX-04 (MUST):** Extract `From`, `Sender`, `Return-Path`, `Reply-To`, `To`, `Cc`, `Subject`, `Date`, `Message-ID`, `Received`, `Authentication-Results`, and `Received-SPF` where present.
- **EX-05 (MUST):** Display each `Received` hop in original order and reconstructed chronological view; flag parsing errors/inconsistencies without overclaiming attribution from untrusted headers.
- **EX-06 (MUST):** Compare display sender, `From`, `Reply-To`, `Return-Path`, and related domains. Mismatch is an indicator, not proof of maliciousness.
- **EX-07 (MUST):** Parse SPF/DKIM/DMARC outcomes and label the source/trust of each verdict.
- **EX-08 (SHOULD):** Optionally verify SPF/DMARC DNS records through DNSScope. A header's claimed result is not equivalent to fresh DNS verification.
- **EX-09 (MUST):** Extract links from plain-text and HTML MIME parts without visiting them. Preserve original link text and decoded destination separately.
- **EX-10 (MUST):** Inventory attachment filename, MIME type, declared size, and SHA-256 where bytes are available. Never open or execute attachments.
- **EX-11 (MUST):** Extract candidate IPs from Received headers and identify private/reserved ranges separately.
- **EX-12 (MUST):** Generate explainable findings: sender mismatch, auth failure, suspicious Reply-To, URL obfuscation, attachment presence, and anomalous Received chain.
- **EX-13 (MUST):** Offer analyst-controlled creation/association of extracted domains, URLs, IPs, email addresses, and file hashes in IOCVault.
- **EX-14 (MUST):** Pivot selected links to URLScope and domains/IPs to DNSScope or IOCVault while retaining case context.
- **EX-15 (MUST):** Store parser version, analysis time, evidence ID, and extracted-field references.

### Necessary enhancements

- **EX-16 (SHOULD):** Compare domain alignment and authentication outcomes with sender identity; distinguish DMARC alignment from string equality.
- **EX-17 (SHOULD):** Decode quoted-printable/base64 MIME bodies safely with decoded-size and recursion limits.
- **EX-18 (SHOULD):** Highlight non-ASCII display-name/domain characters and punycode representations.
- **EX-19 (COULD):** Group related messages by Message-ID/References/In-Reply-To.
- **EX-20 (SHOULD):** Export structured findings while preserving the raw EML unchanged.

### EnvelopeX output

Original evidence reference and SHA-256; parsed headers and Received timeline; SPF/DKIM/DMARC outcomes with trust annotations; sender alignment findings; extracted URLs/domains/IPs/attachments/hashes; explainable findings and analyst disposition; links to IOCVault, URLScope, DNSScope, and correlations.

### Safety rules

- Never load email HTML as active HTML in the application origin.
- Never follow extracted links automatically.
- Never submit raw messages, full headers, attachments, or message bodies to external vendors.
- Mask email addresses and sensitive URL query parameters in audit and rendered output where policy requires it.

## 4.2 LogSleuth — Security Log Investigation Workbench

**Purpose:** Ingest and analyze web-server, authentication, and system logs to identify suspicious activity and connect observations with other evidence.

### Required features

- **LS-01 (MUST):** Upload approved `.log`, `.txt`, and supported structured text formats into the Evidence Vault.
- **LS-02 (MUST):** Parse Apache access logs, Nginx access logs, Linux `auth.log`/SSH authentication events, and common syslog formats.
- **LS-03 (MUST):** Detect likely formats where practical and let analysts select/override the parser.
- **LS-04 (MUST):** Report total lines, parsed lines, skipped/malformed lines, and parser errors; never silently discard unmatched data.
- **LS-05 (MUST):** Preserve raw timestamp and normalize to UTC using explicit timezone assumptions where the source lacks an offset.
- **LS-06 (MUST):** Filter by source/destination IP, username, time range, HTTP method, URI/path, status code, user-agent, and parser-specific fields.
- **LS-07 (MUST):** Support literal search and bounded regex. Limit regex execution to prevent pathological expressions exhausting CPU.
- **LS-08 (MUST):** Detect repeated authentication failures by source IP/account within configurable time windows.
- **LS-09 (MUST):** Highlight spikes in 4xx/5xx, repeated paths, suspicious methods, and high request rates.
- **LS-10 (MUST):** Flag empty/malformed/known automation and unusually repetitive user-agent strings using transparent rules.
- **LS-11 (MUST):** Show event counts over time, top source IPs/accounts/paths, status distribution, and sample events.
- **LS-12 (MUST):** Extract candidate IPs, domains, URLs, usernames, and hashes only from supported fields.
- **LS-13 (MUST):** Pivot selected indicators to IOCVault, URLScope, or DNSScope with case context.
- **LS-14 (MUST):** Every detection shows its rule, threshold/window, match count, time range, and sample records.
- **LS-15 (MUST):** Preserve source artifact and line/record references for every result.

### Necessary enhancements

- **LS-16 (SHOULD):** Saved custom parser profiles for organization-specific formats.
- **LS-17 (SHOULD):** Field mapping to timestamp, source IP, username, event type, URI, status, and other canonical fields.
- **LS-18 (SHOULD):** Cross-log timeline with source labels and clock-skew warnings.
- **LS-19 (COULD):** Historical baseline comparison; statistical deviation is not automatically a confirmed attack.
- **LS-20 (SHOULD):** Saved user- or organization-level searches with permissions.

### LogSleuth output and safety

Output includes parsed events, parser quality summary, normalized timeline, rule detections with sample evidence, aggregations, extracted IOC candidates, and artifact/line references. Never interpret log content as HTML, SQL, shell commands, or templates. Do not run shell commands from search input. Use chunked parsing for large files. The Milestone‑1 target of processing files up to 10 MB within two seconds is a benchmark objective under defined test conditions, not a universal guarantee. Never send raw internal logs to reputation services; send only a single permitted indicator.

## 4.3 IOCVault — Threat Intelligence Investigation Platform

**Purpose:** Maintain a normalized, deduplicated, attributable repository of indicators from cases and approved external sources.

### Required features

- **IOC-01 (MUST):** Support IPv4/IPv6, domain, URL, email address, and file hash. Milestone‑1 specifically lists MD5 and SHA-256; SHA-1 may be supported for legacy lookup but is not a secure integrity hash.
- **IOC-02 (MUST):** Normalize before comparison while preserving the original observed value: IP representation, domain case/trailing dot/IDN, URL host/scheme, email domain, and hash casing.
- **IOC-03 (MUST):** Validate indicators and identify private/reserved IPs, malformed domains, unsupported URL schemes, and invalid hash lengths.
- **IOC-04 (MUST):** Enforce organization-scoped uniqueness on normalized indicator identity. Multiple observations become sightings/relationships, not duplicate IOC rows.
- **IOC-05 (MUST):** Store threat level (`info`, `low`, `medium`, `high`, `critical`), confidence 0–100, tags, source module, first-seen, last-seen, and analyst notes.
- **IOC-06 (MUST):** Support TLP labels and preserve sharing restrictions. Do not assume every indicator is shareable.
- **IOC-07 (MUST):** Record source provider/feed, source reference, ingestion method, observation time, import batch, and actor who created/modified the indicator.
- **IOC-08 (MUST):** Search/filter by exact or partial value, type, threat level, confidence, tag, source, first/last seen, and case.
- **IOC-09 (MUST):** CSV/JSON import with preview, field mapping, validation, rejected-row report, duplicate summary, and explicit commit.
- **IOC-10 (MUST):** CSV/JSON export subject to role, tenant, and TLP policy; every export audited.
- **IOC-11 (MUST):** Keep first-seen and last-seen independent from import time; importing old data must not mark an IOC newly observed.
- **IOC-12 (MUST):** Support active, expired, revoked, false positive, and allowlisted/suppressed dispositions with reason and actor.
- **IOC-13 (SHOULD):** Source-aware expiry and revalidation; old IP/domain reputation must not be assumed current.
- **IOC-14 (MUST):** Link IOC to cases, artifacts, modules, and exact fields/records where it appeared.
- **IOC-15 (MUST):** Show provider, timestamp, normalized result, provider reference, and provider status for each enrichment.
- **IOC-16 (MUST):** Authorized analyst can override local disposition/confidence with a reason while retaining original provider values.

### Necessary enhancements

- **IOC-17 (SHOULD):** STIX 2.1 import/export for supported observables/relationships with source IDs and markings.
- **IOC-18 (SHOULD):** Relationship view for related IPs/domains/URLs/hashes and case sightings, without asserting causation.
- **IOC-19 (SHOULD):** Organization- or case-scoped allowlists with expiry/reason.
- **IOC-20 (SHOULD):** Scheduled feed synchronization with cursor/checkpoint, idempotency, and duplicate control.
- **IOC-21 (SHOULD):** Explain internal confidence factors; do not blindly average incompatible vendor scores.

### Data-model recommendation

Separate the canonical **IOC** entity from **IOC sightings/observations** (where it appeared), **provider enrichment records** (what a vendor returned), and **case correlations** (why it is related). This avoids losing provenance when one indicator appears in many artifacts and sources.

## 4.4 URLScope — Suspicious URL Investigation Workbench

**Purpose:** Safely inspect suspicious URLs, hostnames, redirections, and reputation context.

### Required features

- **URL-01 (MUST):** Accept a pasted URL or one selected from EnvelopeX/LogSleuth/IOCVault.
- **URL-02 (MUST):** Parse scheme, userinfo, hostname, port, path, query, and fragment separately; preserve original and display a redacted form where query values may contain tokens/PII.
- **URL-03 (MUST):** Identify scheme anomalies, IP-literal hosts, userinfo tricks, unusual ports, excessive subdomains, shorteners, suspicious encoding, and unusual paths.
- **URL-04 (MUST):** Display Unicode and ASCII/punycode host forms; flag mixed-script/lookalike patterns as heuristics.
- **URL-05 (MUST):** Detect credential lures, brand terms, misleading host/path relationships, suspicious file extensions, and obfuscation with explainable rules.
- **URL-06 (MUST):** Optionally inspect HTTP redirect headers through a controlled server-side fetcher without browser rendering or JavaScript execution.
- **URL-07 (MUST):** Enforce max hops, connect/read timeouts, response-size limit, scheme allowlist, port policy, and redirect-loop detection.
- **URL-08 (MUST):** Defend against SSRF. Resolve and validate every hop; block loopback, link-local, private, reserved, multicast, IPv4-mapped IPv6, and cloud metadata targets. Revalidate after DNS resolution and protect against DNS rebinding.
- **URL-09 (MUST):** Do not render fetched HTML, execute JS, download arbitrary files, or follow meta-refresh/JS redirects. Fetch bounded headers/minimal metadata only.
- **URL-10 (SHOULD):** Query approved URL intelligence providers through shared adapters after permission/data-sharing checks.
- **URL-11 (MUST):** Produce explainable lexical/structural risk findings separately from external provider results.
- **URL-12 (MUST):** Pivot hostname to DNSScope and URL/domain to IOCVault.
- **URL-13 (MUST):** Store input, analysis metadata, redirect observations, provider references, and analyst disposition under the case.

### Necessary enhancements

- **URL-14 (SHOULD):** Display TLS certificate subject/issuer/validity metadata where safely available; a valid certificate does not prove trustworthiness.
- **URL-15 (SHOULD):** Show percent-decoded and punycode forms separately; never overwrite the original.
- **URL-16 (SHOULD):** Show provider-by-provider reputation and timestamp, including disagreement.
- **URL-17 (SHOULD):** Expand known URL shorteners only through the hardened fetcher and same SSRF controls.

**Privacy rule:** Never submit a URL externally by default. URLs may contain password-reset tokens, session identifiers, email addresses, internal hostnames, or customer-specific paths. Require explicit analyst action, show provider/visibility, and confirm where disclosure is possible.

## 4.5 DNSScope — DNS Threat Investigation Platform

**Purpose:** Investigate domain records, email-authentication policy, DNS behavior, and IP/domain relationships.

### Required features

- **DNS-01 (MUST):** Accept domain, hostname, or IP pivots from other modules.
- **DNS-02 (MUST):** Query A, AAAA, MX, NS, CNAME, TXT, SOA, and PTR where applicable. Initial minimum set is A, AAAA, MX, NS, TXT, CNAME.
- **DNS-03 (SHOULD):** Support system resolver, Google Public DNS DoH, and Cloudflare DoH; show resolver and time.
- **DNS-04 (MUST):** Preserve provider metadata and render record name/type/value/TTL/resolver/query time.
- **DNS-05 (MUST):** Identify SPF TXT records, parse common mechanisms/qualifiers, and flag syntax/lookup-limit issues where reliably determinable.
- **DNS-06 (MUST):** Query `_dmarc.<domain>` and parse policy, alignment, reporting, and percentage fields.
- **DNS-07 (SHOULD):** Accept/extract DKIM selector and query `<selector>._domainkey.<domain>` TXT. DNS alone cannot conclusively evaluate DKIM for a message.
- **DNS-08 (MUST):** Flag low/rapidly changing TTL observations as possible behavior, with heuristic caveat.
- **DNS-09 (MUST):** Compute domain-label entropy/lexical indicators and explain thresholds. High entropy is not proof of DGA.
- **DNS-10 (SHOULD):** Display DNSSEC response indicators and resolver dependence.
- **DNS-11 (SHOULD):** Support PTR lookup for IP pivots.
- **DNS-12 (MUST):** Correlate returned IPs/domains with IOCVault and prior case sightings.
- **DNS-13 (MUST):** Store query, resolver, response, TTL, timestamp, and analyst disposition under the case.

### Necessary enhancements

- **DNS-14 (SHOULD):** Compare multiple resolvers on demand; do not imply recursive answers are authoritative zone state.
- **DNS-15 (COULD):** Add CAA/SRV records.
- **DNS-16 (COULD):** Integrate licensed historical DNS; never imply historical coverage from current DNS queries.
- **DNS-17 (COULD):** Monitor selected domains for zone changes with explicit query frequency.

### DNS interpretation rules

- DNS answers are time- and resolver-dependent.
- Distinguish NXDOMAIN, NODATA, SERVFAIL, timeout, refusal, and successful response.
- Low TTL alone does not prove fast-flux infrastructure.
- SPF TXT presence does not mean SPF passed for a given message.
- Display DNSSEC status separately from threat verdict.

---

## 5. Shared investigation services

## 5.1 Cross-module Indicator Correlation Engine

The correlation engine is a shared service, not a sixth analyst-owned workbench. It links normalized indicators, observations, artifacts, and cases without changing the source evidence.

### Required features

- **COR-01 — Normalize before comparison (MUST):** Normalize indicator types using type-specific rules. Preserve the original observed value alongside the normalized comparison value. Do not blindly lowercase case-sensitive URL paths or file hashes.
- **COR-02 — Match IOCVault (MUST):** Compare extracted IPs, domains, URLs, email addresses, and file hashes against IOCVault records.
- **COR-03 — Match historical evidence (MUST):** Search prior artifacts and observations from the same organization for the same normalized indicator.
- **COR-04 — Scope matches by organization (MUST):** A correlation query must never cross organization boundaries.
- **COR-05 — Persist match context (MUST):** Record the case, artifact, IOC, source module, matched field/value, timestamp, and a concise context description.
- **COR-06 — Explain match provenance (MUST):** Show whether a match came from IOCVault, a prior artifact, a manually entered indicator, or an external provider.
- **COR-07 — Analyst disposition (MUST):** Allow analysts to mark a correlation as relevant, benign/expected, false positive, or needs review, with a reason and actor/time.
- **COR-08 — One-click pivots (MUST):** Open the appropriate workbench with the matched indicator and case context prefilled.
- **COR-09 — Avoid duplicate links (MUST):** Use an idempotent correlation key so repeated analysis does not create duplicate match rows.
- **COR-10 — Preserve evidence (MUST):** A correlation is a derived relationship; it must not modify or overwrite the underlying artifact or IOC.

### Recommended enhancements

- **COR-11 (SHOULD):** Provide a relationship table and a graph view. The table remains the authoritative accessible view; graph nodes must be keyboard-accessible or have an equivalent list.
- **COR-12 (SHOULD):** Filter by case, module, indicator type, time range, disposition, and confidence.
- **COR-13 (SHOULD):** Show repeat sightings, distinct cases, and distinct workbenches for each indicator.
- **COR-14 (COULD):** Add time-window and sequence-based correlation rules. Rules must be explicit, versioned, and explainable.
- **COR-15 (COULD):** Support analyst-defined correlation rules with preview/test mode before activation.

### Correlation interpretation

- An exact IOC match is not, by itself, proof that two events belong to the same campaign.
- A reputation-feed match is not equivalent to an internal observation. Keep external reputation and local evidence as separate provenance classes.
- A missing match means only that no match was found in the currently available dataset.
- Confidence, severity, disposition, and evidence strength are separate attributes and must not be collapsed into one color or score.

## 5.2 Case and investigation management

### Required features

- **CASE-01 — Create case (MUST):** Create a case with a unique human-readable case key, title, description, severity, status, category, creator, and timestamps.
- **CASE-02 — Assign ownership (MUST):** Assign a lead analyst and additional case members. Enforce the user's organization and case permissions.
- **CASE-03 — Lifecycle (MUST):** Support at minimum `open`, `investigating`, `pending`, and `closed`. Reopening a closed case requires permission and an audit event.
- **CASE-04 — Severity (MUST):** Support informational, low, medium, high, and critical. Severity changes require an actor, timestamp, and optional rationale.
- **CASE-05 — Timeline (MUST):** Present chronological case events, evidence additions, parser runs, IOC sightings, correlations, analyst notes, and report exports.
- **CASE-06 — Notes (MUST):** Store timestamped notes with author identity. Distinguish private/internal notes from report-visible notes if both are supported.
- **CASE-07 — Link artifacts (MUST):** Allow artifacts and structured findings from all five workbenches to be linked to one case.
- **CASE-08 — Search and filter (MUST):** Search by case key/title and filter by status, severity, owner, member, created/updated time, and module.
- **CASE-09 — Case access (MUST):** Support organization-wide access policy or case-restricted access; enforce it server-side on every endpoint.
- **CASE-10 — Close with summary (SHOULD):** Require a closure summary and outcome before closure.
- **CASE-11 — Reopen history (MUST):** Preserve earlier status, assignment, and severity transitions; do not simply overwrite the record.

## 5.3 Evidence Vault and chain of custody

### Required features

- **EVD-01 — Quarantine before parsing (MUST):** Store uploaded files in a non-executable directory outside the public web root. Parse from the quarantined copy.
- **EVD-02 — SHA-256 integrity (MUST):** Calculate SHA-256 during intake and store the digest before parsing. Recalculate on download/export verification where appropriate.
- **EVD-03 — Original preservation (MUST):** Preserve original bytes. Parsing and normalization produce derived records and must never alter the source artifact.
- **EVD-04 — Upload validation (MUST):** Validate file size, extension allowlist, detected MIME type, file signature where applicable, and filename length. Treat the client-provided MIME type as untrusted.
- **EVD-05 — Safe filenames (MUST):** Generate server-side storage names; retain the submitted name only as metadata. Prevent path traversal and overwrite attacks.
- **EVD-06 — Storage authorization (MUST):** Every evidence read, download, delete, or export must check organization, case, and role permissions.
- **EVD-07 — Evidence manifest (MUST):** Record artifact ID, organization, case, uploader, source module, original filename, size, media type, SHA-256, storage key, intake time, and parser status/version.
- **EVD-08 — Custody events (MUST):** Record upload, verification, access/download, quarantine, retention action, and authorized deletion events in an append-oriented audit history.
- **EVD-09 — Retention (MUST):** Apply organization retention policies; support legal/incident holds that prevent automatic deletion where authorized.
- **EVD-10 — Download controls (MUST):** Serve downloads through an authorization controller with safe `Content-Disposition` and `X-Content-Type-Options: nosniff`; never expose raw storage paths.
- **EVD-11 — Duplicate detection (SHOULD):** Identify identical SHA-256 artifacts within the organization while preserving each ingestion event and case relationship.
- **EVD-12 — Parser isolation (SHOULD):** Apply time, memory, recursion, and input-size limits to parsers; avoid invoking shell commands with user-controlled data.

## 5.4 Evidence-based report generator

### Required features

- **RPT-01 — Case report (MUST):** Generate a printable HTML report and PDF export for an authorized case.
- **RPT-02 — Report contents (MUST):** Include case metadata, executive summary, scope, timeline, artifacts, SHA-256 values, workbench findings, relevant IOCs, correlations, dispositions, and analyst conclusion.
- **RPT-03 — Provenance (MUST):** Each material finding must reference the artifact, parser result, observation, or external enrichment that supports it.
- **RPT-04 — Snapshot (MUST):** Store a report snapshot/version with generation time and generating user. A later change to the case must not silently rewrite an earlier exported report.
- **RPT-05 — Redaction (SHOULD):** Allow authorized redaction of credentials, personal data, internal hostnames, or unrelated data before sharing.
- **RPT-06 — Report access (MUST):** Apply the same tenant and case permissions to preview, generation, download, and deletion.
- **RPT-07 — Export audit (MUST):** Record the actor, case, report version, export format, timestamp, and redaction profile.
- **RPT-08 — No unsupported verdicts (MUST):** Label heuristic or external-feed statements as such. Do not render a score as a confirmed compromise verdict.

### Recommended enhancements

- **RPT-09 (SHOULD):** Support organization-branded report templates, time zone and classification labels.
- **RPT-10 (COULD):** Export structured machine-readable case bundles (JSON/STIX) with an evidence manifest.
- **RPT-11 (COULD):** Support report approval/sign-off by a SOC Lead or Security Manager.

## 6. External intelligence and enrichment framework

External services are optional enrichment sources. A provider outage must not prevent local parsing, evidence intake, case management, or local correlation.

### Required features

- **EXT-01 — Provider registry (MUST):** Store provider name, adapter type, enabled state, endpoint, credential reference, supported indicator types, permitted actions, and organization-level configuration.
- **EXT-02 — Secret handling (MUST):** Keep API keys out of source control, browser code, HTML, logs, and plaintext audit payloads. Prefer environment variables or an encrypted secret store.
- **EXT-03 — Explicit action (MUST):** Make external lookups visible to the analyst. Any action that submits a URL, file, or other potentially sensitive value requires a clear disclosure and confirmation.
- **EXT-04 — Data minimization (MUST):** Send only the minimum indicator needed. Never upload raw email, log files, attachments, case reports, or internal evidence as a side effect of parsing.
- **EXT-05 — Visibility policy (MUST):** Respect provider visibility choices. Public submission must never be the default for sensitive data.
- **EXT-06 — Provider provenance (MUST):** Store provider, query type, queried indicator, request time, response time, provider verdict, raw response reference, and expiry/freshness metadata.
- **EXT-07 — Rate controls (MUST):** Enforce per-provider, per-key, per-organization quotas and request concurrency limits.
- **EXT-08 — Resilience (MUST):** Implement timeout, bounded retries with backoff, `Retry-After` support, circuit breaker, and graceful partial results.
- **EXT-09 — Cache (SHOULD):** Cache responses according to data volatility and provider terms; show fetched-at and stale status.
- **EXT-10 — Provider disable (MUST):** An organization administrator can disable a provider and revoke/replace its credential.
- **EXT-11 — Audit (MUST):** Record who initiated each external query, the indicator type, provider, visibility, time, and outcome without unnecessarily logging secrets or sensitive payloads.
- **EXT-12 — Licensing controls (MUST):** Store use restrictions and mark providers that are not approved for commercial or production use.

See `external_vendor.md` for the provider shortlist, free-tier limitations, official API documentation, and integration recommendations.

## 7. Security, privacy, and non-functional requirements

### Application security

- **SEC-01 (MUST):** Use PDO prepared statements for every database query containing variable input.
- **SEC-02 (MUST):** Contextually encode untrusted content on output; use `htmlspecialchars` for HTML text/attributes and safe DOM APIs for client-side rendering.
- **SEC-03 (MUST):** Apply CSRF protection to state-changing browser requests.
- **SEC-04 (MUST):** Store passwords using `password_hash()` with a supported modern password-hashing algorithm and verify through `password_verify()`; do not implement custom hashing.
- **SEC-05 (MUST):** Use secure, HTTP-only, SameSite session cookies; rotate session IDs after authentication and privilege changes; enforce idle and absolute timeouts.
- **SEC-06 (MUST):** Require HTTPS in production; configure security headers including CSP, HSTS, frame restrictions, and `nosniff`.
- **SEC-07 (MUST):** Protect against IDOR by checking authorization on the object, not merely hiding UI links.
- **SEC-08 (MUST):** Defend server-side URL fetching against SSRF, private/link-local/loopback IP targets, DNS rebinding, redirects to restricted ranges, and non-HTTP schemes.
- **SEC-09 (MUST):** Validate and constrain regular expressions, parser recursion, upload sizes, decompression, and request timeouts to reduce ReDoS/resource exhaustion.
- **SEC-10 (MUST):** Apply least privilege to database, filesystem, and service accounts.
- **SEC-11 (MUST):** Keep application errors generic to users and detailed in protected server logs; redact credentials, tokens, and sensitive values.
- **SEC-12 (MUST):** Protect audit records from ordinary user alteration/deletion. Administrative correction must itself be recorded.
- **SEC-13 (SHOULD):** Add optional MFA, password policy controls, IP/session review, and suspicious-login alerts.
- **SEC-14 (SHOULD):** Include dependency scanning, static analysis, security testing, and a documented release process.

### Performance and reliability

- The Milestone‑1 target of processing common EML files, IOC lookups, and log files up to 10 MB within 2 seconds should be treated as a benchmark objective, not a guaranteed result. Measure on documented hardware, dataset size, concurrency, and cold/warm cache conditions.
- Use pagination and server-side filtering for large tables and event streams.
- Use indexes for tenant ID, case ID, normalized IOC, timestamps, status, and common filter fields.
- Keep expensive parsing and provider enrichment out of the synchronous web request when practical; use bounded background jobs without introducing an untracked queue.
- Make parser and enrichment jobs idempotent and retry-safe.
- Provide health checks for database, evidence storage, and configured provider connectivity without disclosing secrets.
- Back up the database, evidence store, and encryption keys separately; document restore testing.
- Use InnoDB foreign keys and transactional updates for relationships that must remain consistent.
- Keep timestamps in UTC in storage and render them in the organization's configured timezone.

### Usability and accessibility

- Every important finding must expose source, timestamp, and reason.
- Empty, loading, partial, stale, failed, and permission-denied states must be distinct.
- Tables must support keyboard use, clear column labels, accessible sorting controls, and pagination.
- Severity and status must not depend on color alone.
- Support responsive layouts without hiding critical investigation context.

## 8. End-to-end acceptance workflows

### Workflow A — Phishing email investigation

1. Analyst signs in and selects an authorized organization and case.
2. Analyst uploads an `.eml` file; ThreatSuite validates it, quarantines the original, and calculates SHA-256.
3. EnvelopeX parses headers and authentication results, extracts URLs, sender-related domains/IPs, and attachment hashes.
4. The system stores parser output and IOC sightings, then correlates them with IOCVault and prior cases.
5. The analyst pivots a domain to DNSScope and a URL to URLScope. Any external scan requires a separate explicit action and visibility disclosure.
6. Findings and analyst dispositions appear in the case timeline; the analyst exports a versioned report.
7. Admin/Security Manager can inspect the relevant user activity and audit trail.

### Workflow B — Authentication brute-force investigation

1. Analyst uploads an approved authentication log into a case.
2. LogSleuth parses timestamp, source IP, username, outcome, and source line reference.
3. Analyst filters by time and source IP; the detector groups repeated failures and highlights bursts with the applied threshold shown.
4. Extracted IPs are correlated against IOCVault and historical case observations.
5. Analyst records whether the activity is expected, suspicious, or a false positive and includes rationale.
6. Report includes source log hash, relevant line references, counts, timeline, and correlation provenance.

### Workflow C — Suspicious URL and domain investigation

1. Analyst enters or pivots a URL into URLScope.
2. URLScope parses the URL without rendering the destination page, then presents lexical indicators and safe redirect inspection options.
3. Analyst explicitly chooses whether to query a third-party reputation provider; the UI discloses which URL/indicator will leave the environment and the provider's visibility model.
4. Analyst pivots the domain to DNSScope for records and mail-authentication policy.
5. Correlations, resolver/provider timestamps, and caveats are recorded under the case.

## 9. Data model additions and corrections

The Milestone‑1 report proposes five core tables (`users`, `cases`, `artifacts`, `iocs`, and `correlations`). The organization, permission, auditing, and evidence requirements above need additional structures. The following is a logical model proposal; exact SQL types and migrations should be finalized during implementation.

| Entity/table | Purpose | Important fields / relationships |
|---|---|---|
| `organizations` | Organization profile and tenant boundary | `organization_id`, name, slug, status, timezone, retention settings |
| `users` | Global login identity | user ID, full name, email, password hash, status, MFA metadata, timestamps |
| `organization_memberships` | User-to-organization relationship | organization ID, user ID, membership status, joined/last-active time |
| `roles` | Organization-scoped role definitions | role ID, organization ID or global scope, name, description, system/custom flag |
| `permissions` | Atomic action permissions | permission key, module/resource, action, description |
| `role_permissions` | Role-permission mapping | role ID, permission ID |
| `membership_roles` | User's assigned role(s) within an organization | membership ID, role ID, assigned by/at |
| `user_sessions` | Session inventory and revocation | session ID/hash, user ID, organization ID, created/last seen, IP/user-agent metadata, revoked at |
| `audit_logs` | Append-oriented activity record | tenant, actor, event, resource type/ID, action, result, timestamp, request/correlation ID, safe metadata |
| `cases` | Investigation containers | organization ID, owner, title, summary, severity, status, timestamps |
| `case_members` | Additional case access | case ID, user ID, permission level, added by/at |
| `artifacts` | Original uploaded/created evidence | case ID, module, artifact type, SHA-256, size, storage key, parsed JSON, parser version, timestamps |
| `iocs` | Canonical indicator record | organization ID, type, normalized value, severity, confidence, TLP, tags, first/last seen |
| `ioc_sightings` | Each observation of an IOC | IOC ID, artifact/case/module, original value, field/context, observed at, source type |
| `correlations` | Match relationship across evidence | case/artifact/IOC references, match context, rule/version, disposition, matched at |
| `external_providers` | Provider configuration | organization ID, provider key, enabled state, permitted actions, credential reference, policy flags |
| `external_enrichments` | Provider lookup results | provider, indicator, response reference, verdict, fetched/expiry time, requester, visibility |
| `feed_sync_runs` | Feed synchronization history | provider, start/end, status, records, cursor/ETag, error class |
| `parser_runs` | Parser execution history | artifact, parser/version, state, duration, safe error code, started/completed at |
| `report_snapshots` | Immutable report versions | case, version, format, storage key/hash, generated by/at, redaction metadata |
| `organization_settings` | Tenant configuration | organization, setting key/value, changed by/at |

### Data model rules

- Add `organization_id` directly to tenant-owned tables where it improves isolation and query safety, even if it can be inferred through a parent. Enforce consistency with composite foreign keys or application-level transaction checks.
- Use a membership join rather than a single `role` field on `users`; the same user may hold different roles in different organizations.
- Prefer one canonical IOC row plus many `ioc_sightings`; a single IOC `source_module` field cannot represent every observation.
- Store both normalized and original indicator values.
- Preserve append-only history for role assignment, membership changes, case transitions, evidence custody, and external lookups.
- Keep secrets in a secret manager/environment configuration, not in `external_providers` plaintext columns.
- Avoid treating `audit_logs` as a general debugging log. Operational logs and security audit events have different retention and access requirements.

## 10. Suggested implementation order

### Release 1 — Secure platform foundation

1. Organization profile and tenant-scoped data model.
2. Authentication, session management, RBAC, case access checks.
3. Centralized audit events and administrator activity views.
4. Case management, evidence quarantine, SHA-256, and download authorization.
5. Shared parser result and IOC-sighting contracts.

### Release 2 — Core investigation workbenches

1. IOCVault canonical store and CSV/JSON import/export.
2. EnvelopeX EML/header parsing and IOC extraction.
3. LogSleuth supported log parsers and event filters.
4. Initial local correlation and case timeline.

### Release 3 — Enrichment and remaining workbenches

1. URLScope passive parsing and controlled redirect inspection.
2. DNSScope resolver integration and record analysis.
3. Provider adapter framework and approved external sources.
4. Cross-module correlation views and dispositions.
5. Versioned HTML/PDF reports and security/acceptance testing.

### Explicitly out of scope for the initial project

- Live malware execution or detonation sandbox.
- Kernel-level endpoint agents or EDR response.
- Real-time packet capture and network sensor deployment.
- Automatic blocking, takedown, or remediation actions against third-party infrastructure.
- Unreviewed external submission of raw organizational evidence.
- Enterprise-scale SIEM ingestion/stream processing guarantees.

## 11. Definition of done

A feature is not complete merely because its main screen renders. It is complete when the following are demonstrated:

- Correct organization scoping for every read/write/export/download path.
- Role and case permission checks verified at the server/API layer.
- Relevant successful, denied, and failed actions generate useful audit records.
- Untrusted input is safely parsed and rendered; uploads cannot execute from storage.
- Source evidence remains byte-identical and SHA-256 verification is repeatable.
- Findings include provenance, timestamps, and limitations.
- External actions are explicit, consent-aware, rate-limited, and auditable.
- Empty, partial, timeout, invalid-input, and provider-error paths are tested.
- Automated tests cover normalization, parser edge cases, authorization, tenant isolation, SSRF controls, and correlation idempotency.
- Documentation explains supported formats, dependencies, configuration, backup, restore, and known limitations.

### Minimum acceptance tests

1. A user from Organization A cannot enumerate or retrieve Organization B's cases, IOCs, artifacts, reports, audit events, or provider results by changing identifiers.
2. An Analyst cannot create users, change roles, change retention policy, or view organization-wide audit data unless explicitly granted those permissions.
3. A Security Manager can review the permitted organization activity feed but cannot read passwords, API keys, or secret values from it.
4. Uploading the same file twice yields the same SHA-256 while preserving separate intake/case records where applicable.
5. Renaming an upload to contain `../`, executable extensions, or a forged MIME type cannot cause execution or path traversal.
6. A malicious URL targeting localhost, private address space, cloud metadata, or a redirect to such a target is rejected by URLScope's fetch policy.
7. A provider timeout or quota exhaustion does not fail local parsing or erase already collected findings.
8. Reprocessing an artifact does not create duplicate IOC or correlation rows without a new observation/run record.
9. An external public scan cannot be initiated without a clear indication of what will be submitted and the provider's visibility setting.
10. A report snapshot remains reproducible and records who generated/exported it, even after later case edits.

## 12. Source alignment

The five workbenches, shared Case & Evidence Management, SHA-256 evidence handling, cross-module IOC correlation, report generation, PHP/MySQL architecture, and initial scope boundaries are retained from the ThreatSuite Milestone‑1 report. Organization profiles, tenant isolation, granular permission mapping, organization-level audit dashboards, provider governance, and the extended data model are explicit requirements added to make the requested platform operationally complete. See the uploaded Milestone‑1 report, especially the module descriptions (pages 6–8), system architecture and data flow (pages 9–12), database design (pages 13–15), and GUI design (pages 15–17).
