# ThreatSuite — UI / UX Design System

**Document:** `ui_design.md`  
**Product:** ThreatSuite — Unified Security Investigation & Intelligence Platform  
**Design target:** Professional analyst workbench for SOC, incident-response, and security-lab workflows  
**Baseline stack:** HTML5, CSS3, Bootstrap 5, JavaScript/AJAX, PHP MVC  
**Default theme:** Dark, low-glare, high-information-density interface

---

## 1. Design objective

ThreatSuite must look and behave like an operational security workbench, not a marketing website, generic admin template, or cyberpunk-themed dashboard. Its visual hierarchy must prioritize evidence, investigation context, timestamps, provenance, and analyst decisions.

The UI must support long investigation sessions, rapid pivoting across five workbenches, large tabular datasets, and careful review of untrusted input. It must remain predictable: the same action, severity, status, data type, and navigation pattern must look and behave consistently throughout the product.

### Design principles

1. **Evidence before decoration:** Prefer source details, context, and explanation over decorative charts or large vanity metrics.
2. **Consistent mental model:** Organization → Case → Artifact / Observation → Finding → Correlation → Report.
3. **Progressive disclosure:** Show the information needed for the current decision; make deep technical details available without overwhelming the default view.
4. **Visible provenance:** Every finding should expose its source, timestamp, parser/provider, and confidence or limitation.
5. **Safe-by-default interactions:** External lookups, public submissions, evidence deletion, access changes, and case closure must be explicit actions.
6. **No color-only meaning:** Labels, icons, text, and status must accompany color.
7. **High information density, controlled spacing:** Analysts need useful context without cramped tables or oversized empty cards.
8. **Accessible operation:** Keyboard navigation, focus visibility, readable contrast, semantic structure, and accessible tables are required.
9. **Tenant awareness:** The active organization and case context must be visible anywhere data could be misinterpreted.
10. **Calm visual language:** Use restrained colors, minimal motion, no glowing borders, no neon gradients, and no unnecessary animation.

---

## 2. Global layout and shell

### 2.1 Primary application frame

Use a persistent application shell after login:

- **Left sidebar:** Primary navigation and workbench switching.
- **Top application bar:** Organization context, breadcrumb/current case, global search, notifications, help, and user menu.
- **Main content region:** Current workbench or administration page.
- **Optional right-side inspector:** Contextual details, selected event/IOC metadata, or activity detail. It must never obscure the primary task by default.

Recommended desktop proportions:

| Area | Target |
|---|---:|
| Sidebar | 248 px expanded; 68 px collapsed |
| Top bar | 56–60 px |
| Main content horizontal padding | 24–32 px |
| Main content max width | Flexible; avoid narrow fixed-width layouts for investigation tables |
| Right inspector | 320–400 px when opened |

Sidebar may collapse, but must preserve accessible labels and tooltips. Its state may persist per user, not globally for all users.

### 2.2 Sidebar navigation hierarchy

**Brand / workspace header**
- ThreatSuite shield mark and product name.
- Active organization selector when user belongs to more than one organization.
- Current organization name must remain visible in the expanded sidebar or top bar.

**Primary navigation**
1. SOC Dashboard
2. Cases & Evidence
3. Workbenches
   - EnvelopeX — Email
   - LogSleuth — Logs
   - IOCVault — Intelligence
   - URLScope — URLs
   - DNSScope — DNS
4. Correlations
5. Case Reports

**Administration** — only render links permitted to the signed-in user:
- Organization Profile
- Users & Roles
- Activity & Audit
- External Providers
- Retention & Security Settings

**Bottom navigation**
- Help / Documentation
- Current user identity and role
- Sign out

Do not show disabled administrative links as though they are usable. If a feature is unavailable, either omit it based on authorization or show a clearly disabled item with an explanation when discoverability is important.

### 2.3 Top application bar

Required elements:
- Breadcrumb path, for example `Cases / TS-2026-0042 / EnvelopeX`.
- Active organization context.
- Current case context if the page is case-bound.
- Global search entry point with keyboard shortcut hint if implemented.
- Notification indicator with unread count and accessible label.
- User avatar/initials, display name, active role, and account menu.

Do not display the user's email, organization slug, or internal numeric identifiers in every page header when not needed.

### 2.4 Page header pattern

Every primary page should use one consistent header structure:

- Breadcrumbs above or beside the title.
- Page title and one-sentence purpose.
- Optional small context line: case key, organization, parser/provider, or time range.
- Primary action aligned consistently (e.g., New Case, Upload Artifact, Add IOC, Run Lookup).
- Secondary actions grouped into an overflow menu when space is limited.

Avoid multiple competing primary buttons on a single page.

---

## 3. Visual design tokens

The following values are design-system starting tokens. Implement them as CSS custom properties and Bootstrap theme overrides. Do not scatter literal colors through individual components.

### 3.1 Dark palette

| Token | Hex | Usage |
|---|---|---|
| `--ts-bg` | `#0B1220` | Main application background |
| `--ts-sidebar` | `#0F172A` | Sidebar / navigation background |
| `--ts-surface` | `#111C2E` | Cards, panels, table containers |
| `--ts-surface-raised` | `#172438` | Popovers, menus, dialogs, raised panels |
| `--ts-surface-muted` | `#1B293D` | Subtle inset regions and selected rows |
| `--ts-border` | `#2A3A50` | Default dividers and panel borders |
| `--ts-border-strong` | `#3A4D66` | Focused/active boundaries and stronger separators |
| `--ts-text` | `#E8EEF6` | Primary text |
| `--ts-text-muted` | `#A9B7C9` | Secondary text |
| `--ts-text-subtle` | `#8293AA` | Supporting labels, timestamps, metadata |
| `--ts-primary` | `#3B82F6` | Primary action and selected navigation |
| `--ts-primary-hover` | `#2563EB` | Primary action hover |
| `--ts-focus` | `#93C5FD` | Visible keyboard focus indicator |
| `--ts-success` | `#22C55E` | Confirmed successful operation / benign status only |
| `--ts-warning` | `#F59E0B` | Caution, pending review, partial confidence |
| `--ts-danger` | `#EF4444` | Critical risk, destructive action, failure |
| `--ts-info` | `#38BDF8` | Informational state, metadata, neutral notice |

The palette is not a threat-scoring model. Components must also use text labels and accessible icons. Check actual foreground/background contrast after implementation; token pairs are not exempt from contrast testing.

### 3.2 Severity mapping

| Severity | Semantic treatment | Required label |
|---|---|---|
| Critical | Muted red/danger | `Critical` |
| High | Orange-red / strong warning | `High` |
| Medium | Amber | `Medium` |
| Low | Blue | `Low` |
| Informational | Slate/neutral | `Informational` |

Severity badge design must be consistent in cases, IOCs, detections, correlations, and reports. Do not use a large filled badge that dominates the row. Use a compact pill or a small colored marker plus text.

### 3.3 Separate semantic dimensions

Never reuse one visual label or color mapping for these different concepts:
- **Severity:** assessed impact/priority.
- **Confidence:** how strongly the evidence supports the assessment.
- **Status:** workflow state such as Open, Investigating, Pending, Closed.
- **Disposition:** analyst judgement such as Relevant, Expected, False Positive, Needs Review.
- **Provider verdict:** provider-specific response, not ThreatSuite's final verdict.
- **Freshness:** Current, Stale, Expired, Unknown.

### 3.4 Typography

Preferred font stack:

```css
font-family: Inter, ui-sans-serif, system-ui, -apple-system,
             BlinkMacSystemFont, "Segoe UI", sans-serif;
```

Use a bundled/licensed Inter font only if the project distribution includes the correct license; otherwise use the system stack.

| Text role | Target size | Weight | Usage |
|---|---:|---:|---|
| Page title | 24 px | 600 | Main page heading |
| Section title | 18 px | 600 | Panel/section heading |
| Card title | 14–16 px | 600 | KPI and card headers |
| Body | 14 px | 400 | Standard interface text |
| Table body | 13–14 px | 400 | Data rows |
| Labels | 12 px | 500 | Field labels, compact metadata |
| Helper text | 12 px | 400 | Guidance and validation |
| Technical data | 12–13 px | 400 | IPs, hashes, URLs, IDs, log values |

Use tabular numerals for counts, dates, durations, and scores. Use a monospace font for technical strings:

```css
font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas,
             "Liberation Mono", monospace;
```

Technical values must wrap or horizontally scroll safely; never allow long hashes or URLs to break the page layout.

### 3.5 Spacing, shape, and elevation

- Use a 4 px base spacing grid: 4, 8, 12, 16, 20, 24, 32, 40, 48.
- Standard card padding: 16–20 px.
- Standard form-field gap: 16 px.
- Standard section gap: 24–32 px.
- Standard control radius: 6–8 px.
- Card radius: 8–10 px.
- Dialog radius: 10–12 px.
- Border-first separation is preferred over heavy shadows.
- Use elevation only for menus, popovers, dialogs, and genuinely layered surfaces.

### 3.6 Motion

- Use motion only to clarify opening/closing, loading, or state transition.
- Default transition duration: 120–180 ms.
- Avoid continuous animated backgrounds, pulsing indicators, parallax, and decorative scanning effects.
- Respect reduced-motion user preferences.
- Never communicate a critical alert only through animation.

---

## 4. Iconography rules

### 4.1 Icon library

Use one icon family consistently: **Lucide** (or the equivalent first-party Lucide icon package already available in the frontend stack). Do not mix unrelated icon packs, emoji, Unicode pictograms, or custom stroke styles.

### 4.2 Standard sizes

| Size | Usage |
|---|---|
| 16 px | Table actions, compact inline controls |
| 18 px | Navigation rows, buttons, form adornments |
| 20 px | Standard feature icons |
| 24 px | Empty states or major page illustrations, used sparingly |

Default stroke width should be consistent (approximately 1.75–2 px). Icons must align optically with text and use the same visual weight.

### 4.3 Icon assignment

| Function | Recommended icon name |
|---|---|
| ThreatSuite / security overview | `shield-check` |
| Dashboard | `layout-dashboard` |
| Cases | `folder-open` |
| EnvelopeX | `mail-search` or `mail` |
| LogSleuth | `file-search` |
| IOCVault | `database` |
| URLScope | `scan-search` or `link` |
| DNSScope | `network` |
| Correlations | `git-merge` |
| Reports | `file-chart-column` or `file-text` |
| Organization | `building-2` |
| Users | `users` |
| Roles / permissions | `shield-user` or `key-round` |
| Activity / audit | `activity` or `clipboard-list` |
| External providers | `plug` |
| Settings | `settings` |
| Search | `search` |
| Filter | `list-filter` |
| Upload | `upload` |
| Download | `download` |
| Add / create | `plus` |
| More actions | `ellipsis` |
| Warning | `triangle-alert` |
| Threat / security alert | `shield-alert` |
| Block / prohibited | `ban` |
| Time / history | `clock` |
| External destination | `external-link` |
| Refresh | `refresh-cw` |
| Success / verified | `check-circle-2` |
| Failure | `x-circle` |
| Expand / collapse | `chevron-down`, `chevron-right` |

Verify names against the exact installed Lucide package/version before implementation. A missing icon must be replaced with a valid icon from the same family, not an emoji or unrelated glyph.

### 4.4 Icon behavior

- An icon-only control must have an accessible name and tooltip.
- Do not use the same icon to mean two materially different actions in the same context.
- Destructive actions must not be represented by a generic ellipsis alone; place them in an explicit action menu and confirm.
- Module icons must remain stable across the sidebar, breadcrumbs, cards, report headings, and case timeline.

---

## 5. Reusable component standards

Build reusable components rather than reimplementing styles per page. Component names below are conceptual; map them to the chosen PHP/Bootstrap/JavaScript implementation.

### 5.1 Buttons

| Variant | Appearance | Usage |
|---|---|---|
| Primary | Solid primary blue | One main action per view, e.g. Create Case, Run Analysis |
| Secondary | Surface with border | Supporting action, e.g. Cancel, Preview |
| Ghost | Transparent | Low-emphasis navigation or table actions |
| Danger | Solid or outlined danger | Delete, revoke, destructive operation |
| Link | Text with optional icon | Inline navigation and safe pivots |

Rules:
- Default height 36–40 px; compact table action 30–32 px.
- Use a clear verb: `Upload Artifact`, `Add IOC`, `Run DNS Lookup`.
- Show loading state and prevent duplicate submission while a request is running.
- Do not replace a button's label with a spinner without preserving an accessible name.
- Dangerous actions require a confirmation step that identifies the object and consequence.
- A disabled button must have an explanation when the reason is not obvious.

### 5.2 Form controls

- Place labels above controls; do not rely on placeholder-only labels.
- Mark required fields in text, not only with color or an asterisk.
- Provide inline validation near the field and a summary for multi-field submission errors.
- Preserve entered values after recoverable validation failures.
- Use helper text for formats, side effects, visibility, and data sharing.
- Use password/API-key reveal controls only when appropriate; default secrets to masked.
- API keys must never be returned from the backend after save. Render only masked metadata such as `Configured` or a suffix if policy permits.
- Use select inputs for bounded options; use autocomplete/search for large entities.
- Confirm time zone and timestamp interpretation where dates are operationally important.

### 5.3 Cards and KPI tiles

- Use cards for coherent groups of information, not for every individual value.
- KPI cards must define the time range and scope of the metric.
- Prefer four or fewer KPI tiles in the first dashboard row.
- A KPI must link to the filtered records that substantiate it.
- Do not present an unqualified total without indicating active organization and time window.
- Avoid giant numbers, gradients, and decorative sparkline charts with no decision value.

### 5.4 Data tables

Tables are a primary interface component in ThreatSuite.

Required behavior:
- Sticky header when a table scrolls independently.
- Server-side pagination for potentially large result sets.
- Sort controls with visible direction and accessible labels.
- Column filtering and global search where relevant.
- Clear empty state and result count.
- Row selection only when a bulk action exists.
- Stable row height target: 40–44 px.
- Numeric columns right-aligned; timestamps and identifiers visually consistent.
- Technical values shown in monospace where appropriate.
- Long text truncated only with an accessible way to inspect the full value.
- Row actions grouped consistently at the far right.
- Never put an entire case or artifact JSON object into one table cell.

Default table density should be compact but readable. Provide a density preference only if it can be implemented consistently across the product.

### 5.5 Badges and status indicators

- Every badge must contain a text label.
- Use compact badges for severity, status, provider source, disposition, and freshness.
- Do not place more than two or three badges in a crowded cell; move secondary metadata to a detail panel.
- Provider branding must not imply endorsement or a confirmed verdict.
- A green badge must not be used to mean “no reputation result” or “provider unavailable.”

### 5.6 Tabs, accordions, and detail panels

- Tabs represent peer sections of the same record (Overview, Evidence, Timeline, Correlations, Activity).
- Accordions are for secondary technical detail, not primary workflow steps.
- Preserve tab selection when returning from a pivot where practical.
- Detail panels should provide a close control, title, and independent scroll if long.
- Do not nest multiple layers of tabs.

### 5.7 Dialogs and confirmation modals

Use dialogs for decisions that interrupt a workflow:
- Delete/revoke user or evidence.
- Close/reopen a case.
- Change organization retention or security policy.
- Submit a URL/file to a third-party provider.
- Run an action that exposes data externally.

Confirmation text must state the object, action, and consequence. Avoid generic `Are you sure?` prompts.

### 5.8 Toasts, alerts, and inline notices

- Toasts confirm short-lived actions such as “Case assigned.”
- Inline alerts explain persistent conditions such as an unavailable provider or stale result.
- Error banners should describe what failed and what can be done next without exposing stack traces.
- A timeout should not be reported as a negative threat verdict.
- Avoid stacking several identical toast messages for one operation.

### 5.9 Code / evidence viewers

For email headers, URLs, hashes, and log lines:
- Use monospace text and preserve the source representation.
- Support copy-to-clipboard with a visible confirmation.
- Highlight matching substrings without changing the underlying value.
- Show line numbers or source offsets for log evidence where feasible.
- Distinguish raw source from parsed/normalized values.
- Escape HTML and never render email HTML or remote URL content as trusted application markup.
- Long payloads should be collapsible with a clear expand action.

### 5.10 Charts and visual analysis

- Charts must answer a specific investigation question.
- Label axes, units, time zone, and sample window.
- Provide a table/list equivalent for exact values and accessible navigation.
- Use restrained palettes and avoid using the severity colors for unrelated series.
- Never imply statistical confidence or causation that the data does not establish.

---

## 6. Page-level UI specifications

## 6.1 Authentication and onboarding

### Login screen

Layout:
- Centered login panel within a calm dark background.
- ThreatSuite mark/name and concise product descriptor.
- Email and password fields, password visibility toggle, sign-in button.
- Password recovery link when enabled.
- Generic authentication failure message that does not reveal whether an account exists.
- Optional organization selector only when the account has multiple organization memberships or tenant discovery is explicitly designed.

Do not put security claims, fake activity graphs, or marketing hero art on the login screen.

### First-run organization setup

- Guided setup for organization name, slug, timezone, default retention, initial administrator, and security options.
- Clearly distinguish required configuration from optional metadata.
- Do not permit a partially configured organization to become operational without at least one active Organization Administrator.

## 6.2 SOC Dashboard

Purpose: provide a quick operational overview and direct entry points into current cases and findings.

Recommended layout:
1. Page heading: `Security Operations Overview` with organization context and time-range selector.
2. KPI strip: Active Cases, Open High/Critical Cases, Tracked IOCs, Cross-Module Matches. Use only metrics backed by current tenant data.
3. Main two-column area:
   - Active Investigation Cases table.
   - Recent Cross-Module Correlations table.
4. Secondary area:
   - Recent Alerts / Detections.
   - Analyst Activity summary, only for users with permission.
   - Provider health/freshness summary for administrators or SOC Leads.

Dashboard rules:
- Every metric must be clickable to a filtered list.
- Scope and time range must be visible.
- Do not mix organization-wide statistics with the user's assigned-case count without labeling each.
- Do not expose another user's private activity to analysts.
- Avoid donut charts and graphs unless they reveal a real operational pattern.

## 6.3 Cases & Evidence

### Case list

Columns:
- Case ID / title
- Severity
- Status
- Lead analyst
- Last activity
- Workbenches involved
- Updated time

Controls:
- Search, status/severity filters, owner filter, date range, create case.
- Saved filters may be added later.

### Case workspace

Header:
- Case ID/title, severity, status, owner, members.
- Primary actions: Add Artifact, Add Note, Assign, Generate Report.
- More menu: Close/Reopen, Edit Metadata, Manage Access.

Tabs:
1. Overview — summary, severity/status, key findings, assigned members.
2. Timeline — chronological case events and audit-visible case actions.
3. Evidence — artifacts, hashes, parser status, downloads.
4. IOCs — observed indicators and source references.
5. Correlations — cross-module matches and analyst dispositions.
6. Reports — versioned report snapshots.

Use a compact right-side inspector for a selected artifact or IOC. The case key must remain visible when the analyst pivots to a workbench.

## 6.4 EnvelopeX — Email Investigation

Primary tasks: ingest an `.eml` file or raw headers, inspect sender/authentication details, extract indicators, and pivot into other workbenches.

Recommended layout:
- Header: `EnvelopeX — Email Investigation`, case context, upload/import action.
- Left/main panel: parsed message overview and email-header timeline.
- Right panel: authentication verdict summary, sender identity fields, and artifact integrity.
- Lower tabs: Headers, Received Chain, URLs & Domains, Attachments, Authentication, Correlations, Raw Source.

Display requirements:
- From, Return-Path, Reply-To, Message-ID, Date, Subject, and Received hops.
- SPF, DKIM, and DMARC as separate results with their own evidence and limitations.
- For each URL: parsed host, destination domain, extracted-from field, and pivot action.
- For each attachment: original filename, media type, size, SHA-256, and safe handling status.
- Raw `.eml` source must be shown as escaped text, never rendered as active email HTML.
- Authentication failure must not automatically be presented as proof of phishing.

Risk summary must explain which observations contributed to the result and allow the analyst to review individual signals.

## 6.5 LogSleuth — Security Log Investigation

Primary tasks: upload supported logs, parse events, filter records, inspect anomalies, and extract indicators.

Recommended layout:
- Header with selected case, source type, parser status, and upload action.
- Filter bar: time range, source IP, username, event/result, HTTP status, user-agent, and custom query/regex.
- Main event table: timestamp, source IP, identity, event/action, outcome/status, request/resource, detection tags.
- Side panel: selected event details, raw line, source line number, parsed fields, and IOC pivots.
- Detection summary: failed-login bursts, unusual HTTP status spikes, suspicious user-agents, and frequency anomalies.

Controls:
- Show parser support and skipped-line count.
- Show active filter chips and provide `Clear filters`.
- Regex must be marked as advanced, validated, and subject to input/time limits.
- Detection thresholds and grouping windows must be visible and explainable.
- Do not label a high-volume IP malicious solely because it is frequent.

## 6.6 IOCVault — Threat Intelligence Repository

Primary tasks: search, create, enrich, tag, score, import/export, and deduplicate IOCs.

Recommended layout:
- Header with `Add IOC`, `Import`, `Export`, and optional bulk actions.
- Search-first interface with filters for IOC type, threat level, confidence, TLP, source, first/last seen, and tags.
- Table columns: indicator, type, severity, confidence, TLP, tags, first seen, last seen, sightings, source count.
- Detail view tabs: Overview, Sightings, External Enrichment, Related Cases, History.

Requirements:
- Show normalized value and original observed form where they differ.
- Display provider reputation separately from analyst assessment.
- Display evidence sources and last-enriched timestamp.
- Make false-positive/benign disposition visible.
- Bulk import must provide a dry-run preview, validation errors, deduplication summary, and confirmation before commit.
- CSV/JSON export must apply tenant and permission checks and show what scope is being exported.

## 6.7 URLScope — Suspicious URL Investigation

Primary tasks: parse URL structure, identify lexical/obfuscation indicators, and optionally inspect redirects without rendering the destination.

Recommended layout:
- Header with URL input, case context, `Analyze` action, and separate external-enrichment action.
- Parsed URL structure panel: scheme, username/password presence, host, subdomain, registrable domain, port, path, query, fragment.
- Risk-signal list: punycode/IDN, IP-literal host, excessive subdomains, suspicious tokens, encoded content, credential lure patterns.
- Redirect panel: ordered hop list with status code, host, IP policy result, and fetch timestamp.
- Related data: DNS pivot, IOC matches, prior sightings, and provider enrichment.

Safety UI:
- Make clear that page content is not being rendered or executed.
- Show external submission visibility before a provider scan.
- Display blocked redirects or SSRF policy rejections as safety controls, not as evidence of maliciousness.
- Do not display a green “Safe” verdict solely because no lexical signal or provider match was found.

## 6.8 DNSScope — DNS Threat Investigation

Primary tasks: inspect DNS answers and domain mail-authentication policy, then relate infrastructure to other evidence.

Recommended layout:
- Header with domain/IP query, resolver selector, case context, and query action.
- Summary strip: resolved addresses, MX presence, SPF status, DMARC policy, DNSSEC response indicator.
- Record tabs: A, AAAA, MX, NS, CNAME, TXT, SOA, PTR.
- Record table columns: name, type, value, TTL, resolver, query time.
- Analysis panel: TTL observations, domain-label entropy, SPF/DMARC parsing, related IOCs/cases.

Requirements:
- Show `NXDOMAIN`, `NODATA`, `SERVFAIL`, timeout, refused, and successful responses distinctly.
- Include resolver identity and lookup time.
- Clearly distinguish DNS policy records from authentication verdicts for an actual email.
- Show heuristic caveats beside fast-flux/DGA indicators.

## 6.9 Correlations

Purpose: help analysts understand why two observations or investigations are connected.

Default view:
- Filter bar: time, indicator type/value, module, case, disposition, confidence.
- Correlation table: indicator, match source, source module, related module/case, context, first/last observed, disposition.
- Optional graph mode for exploration; keep the table as the accessible and audit-friendly representation.

Detail view:
- Matched indicator and normalized value.
- Source artifact and field/context.
- Matching IOCVault record or historical sighting.
- Match timestamp and rule/version.
- Analyst disposition and rationale.
- Buttons for relevant workbench pivots.

Do not visually imply a causal link where only a shared indicator match exists. Use the language `matched`, `observed in`, or `related by indicator`, not `caused by`.

## 6.10 Case Reports

- Case report list with case ID, title, version, format, generated by, generated at, and redaction state.
- Preview page with section navigation and evidence references.
- Clearly identify report snapshot time and whether case data changed afterward.
- Export buttons must use the same permission and audit process as report generation.
- Avoid visually presenting a generated report as a signed or legally certified document unless a real signature workflow exists.

## 6.11 Organization Profile and Administration

### Organization Profile

Sections:
- Identity: organization name, logo, slug, contact details.
- Preferences: timezone, locale, date/time format.
- Security: session policy, MFA policy, upload limits, allowed file types.
- Data governance: evidence retention, audit retention, hold settings.
- Organization status and administrator list.

Changes to identity, retention, and security configuration require permission and an audit event.

### Users & Roles

Users table:
- Name, email, membership status, organization role(s), last login, last activity, MFA status.

User detail:
- Organization membership, assigned roles, case access, active sessions, recent security events.

Role editor:
- Permission matrix grouped by resource and action.
- Clearly differentiate view, create, update, delete, export, administer, and audit-view actions.
- Warn before granting broad administrative permissions.
- Role assignment/revocation must be audited.

### Activity & Audit

This page is restricted to authorized administrators/security managers/auditors.

Filters:
- User, action, resource, module, result, severity, IP, time range, case ID.

Table:
- Time, actor, action, module/resource, target, result, source IP/session, correlation/request ID.

Detail drawer:
- Event summary, actor, timestamp, organization, target, previous/new values where appropriate, request metadata, and related event chain.

Privacy rules:
- Never display password values, API keys, session secrets, or raw authentication tokens.
- Audit records should distinguish user-initiated activity from automated system jobs.
- Provide export only to roles explicitly permitted to export audit data; export itself is audited.
- Do not implement silent employee surveillance. The product must expose an organization policy describing which activities are logged and who can review them.

### External Providers

Table:
- Provider name, enabled/disabled, supported lookup types, credential status, quota/health, last successful request, policy classification.

Provider detail:
- API credential setup (masked), permitted actions, default visibility, retention/caching policy, rate limits, last sync/request history, test connection action.
- Display a clear warning for commercial-use restrictions or public/unlisted submissions.
- A test connection should perform a minimal safe request and must not submit case evidence.

---

## 7. Interaction states and feedback patterns

Every data-driven component must define the following states.

| State | Required presentation |
|---|---|
| Initial / idle | Purpose, expected input, and available action |
| Loading | Progress indicator, operation label, and duplicate-submit prevention |
| Empty | Explain that no records exist or no records match; offer relevant next action |
| Partial | Show completed results and clearly identify missing providers/parsers |
| Success | Confirm exactly what completed and link to resulting object |
| Warning | Explain a non-blocking risk, stale value, or policy limitation |
| Error | Explain the failed operation and safe retry/recovery path |
| Permission denied | Explain insufficient permission without revealing protected object details |
| Stale | Show fetched/updated time and a refresh action where available |
| Offline/provider unavailable | Preserve local work and distinguish provider failure from a negative verdict |

### Severity, risk, and verdict language

- Use `No match found`, not `Safe`, when an enrichment provider returns no matching indicator.
- Use `Unknown` when evidence is insufficient.
- Use `Could not determine` for parser/lookup failure.
- Use `Potentially suspicious` for heuristic indicators.
- Use `Confirmed` only when the underlying evidence and defined workflow justify that state.
- Always show the source and timestamp of provider verdicts.

### Confirmation language examples

**External URL submission:** Identify the provider, exact URL/indicator or a safe masked preview, visibility (Public/Unlisted/Private), and whether the provider may retain or share the submission. Require a deliberate confirmation.

**Evidence deletion:** Identify the artifact, case, retention implications, and whether deletion is irreversible or blocked by a hold.

**Role escalation:** Identify the user, organization, role, and permissions being granted.

---

## 8. Responsive behavior

| Breakpoint | Layout behavior |
|---|---|
| `>= 1440 px` | Full sidebar, multi-column dashboards, optional inspector |
| `1024–1439 px` | Full/collapsible sidebar; reduce dashboard columns; keep core tables readable |
| `768–1023 px` | Collapsible navigation; single-column page sections; inspector becomes drawer |
| `< 768 px` | Mobile navigation drawer; stacked panels; tables become horizontally scrollable or focused record lists |

Responsive requirements:
- Do not hide severity, case ID, time, or critical status on narrow screens.
- Provide a mobile-friendly detail view for tables rather than shrinking all columns to unreadable widths.
- Keep primary actions reachable without horizontal scrolling.
- Ensure modals fit available viewport height and scroll internally.
- Long hashes, domains, email addresses, and URLs must wrap or have a horizontal overflow region.

ThreatSuite's primary use case is desktop analyst work. Mobile layout is for review and limited actions; do not optimize the design by sacrificing desktop investigation density.

---

## 9. Accessibility requirements

Target **WCAG 2.2 AA** for the user-facing application.

- All functions must be operable via keyboard.
- Focus indicators must be clearly visible on every interactive element.
- Text and UI components must meet applicable contrast requirements.
- Use semantic headings in a logical hierarchy.
- Provide labels and accessible names for icon-only controls.
- Associate validation messages with form controls.
- Announce asynchronous status changes to assistive technology where appropriate.
- Do not communicate status by color, shape, or position alone.
- Tables must use semantic headers and accessible sorting labels.
- Provide text alternatives for graphs and relationship visualizations.
- Respect reduced-motion preferences.
- Ensure dialogs manage focus and return focus to the invoking control when closed.

---

## 10. Frontend implementation rules

### 10.1 Component architecture

Create shared components for:
- Application shell, sidebar, top bar, breadcrumbs.
- Page header and action group.
- Buttons, form controls, validation, and field help.
- Data table, pagination, sorting, filters, filter chips.
- Severity/status/confidence/disposition/freshness badges.
- KPI tile, alert banner, toast, empty state, loading state.
- Modal, confirmation dialog, dropdown, popover, detail drawer.
- Technical value display, code block, copy control.
- Timeline item, evidence card, IOC row, correlation row.

Workbenches should compose these shared pieces. Do not fork a separate visual system for each workbench.

### 10.2 Bootstrap integration

- Use Bootstrap 5 for grid, base layout, and accessible primitive behavior where appropriate.
- Override Bootstrap variables/classes through a centralized ThreatSuite theme layer.
- Avoid ad hoc inline CSS and one-off color classes.
- Use design tokens for all surfaces, borders, text, semantic status, spacing, radius, and typography.
- Verify the chosen Bootstrap component behavior is keyboard- and screen-reader-compatible; customize when it is not.

### 10.3 Data handling and rendering

- Treat all email, log, URL, DNS, IOC, provider, and user-supplied content as untrusted.
- Render raw evidence only as escaped text.
- Never use `innerHTML` with untrusted values.
- Use safe DOM APIs and server-side output encoding.
- Do not insert secrets into frontend JavaScript configuration.
- Avoid rendering large payloads synchronously; use pagination/collapse and bounded loading.
- Keep the displayed value, normalized value, and source value distinct when normalization changes representation.

### 10.4 Naming and consistency

Use stable UI terminology:
- `Case` for the investigation container.
- `Artifact` for original evidence or a stored analysis object.
- `IOC` / `Indicator` for a normalized threat indicator.
- `Sighting` for an occurrence of an indicator in a specific source.
- `Correlation` for a relationship inferred from matching data.
- `Enrichment` for external provider data.
- `Disposition` for analyst judgement.

Avoid switching between synonyms such as incident/ticket/case unless the data model truly distinguishes them.

---

## 11. Design quality gates

A page or component is ready for merge only when all applicable checks pass:

- Uses approved design tokens; no arbitrary hex colors in feature-level CSS.
- Uses the standard icon family and semantic icon assignments.
- Has a clear primary action and predictable hierarchy.
- Has loading, empty, error, permission-denied, and partial/stale states where applicable.
- Supports keyboard interaction and visible focus.
- Has accessible labels and non-color status cues.
- Keeps evidence, technical values, and tenant context readable.
- Does not expose cross-organization data or unauthorized controls.
- Has safe confirmation for external submission and destructive actions.
- Does not render untrusted source content as active HTML.
- Works at desktop, tablet, and mobile breakpoints without hiding critical facts.
- Uses accurate language: no unsupported “safe”, “malicious”, “confirmed”, or “blocked” claims.

## 12. Relationship to feature requirements

This document defines presentation and interaction standards for the platform and the five workbenches described in `features_list.md`. Functional authorization, audit events, evidence retention, tenant isolation, provider policy, and safe parsing must be implemented server-side; hiding a button or menu item is not a security control.
