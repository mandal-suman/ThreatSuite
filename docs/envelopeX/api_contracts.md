# EnvelopeX — Service Interfaces & HTTP Route Contracts

## Domain Contracts
- `ThreatSuite\Modules\EnvelopeX\Contracts\ParsedEmailMessage`: Immutable DTO representing headers, MIME part tree, plaintext/HTML bodies, raw attachment payloads, parse warnings, and timing.
- `ThreatSuite\Modules\EnvelopeX\Contracts\EmailConnectorInterface`: Abstraction implemented for enterprise mail connectors (`validateConfiguration`, `fetchReportedMessages`, `requiredScopes`).

## HTTP Routes (`src/Core/App.php` -> `EnvelopeXController`)
| Method & Path | Permission | Purpose |
|---|---|---|
| `GET /envelopex` | `cases.read` | Ingestion workbench & searchable submission history |
| `POST /envelopex/analyze` | `cases.read` + `analysis.run` | Batch/single `.eml`, raw header, raw MIME, or vault artifact submission |
| `GET /envelopex/{uid}` | `cases.read` + case access | 11-tab forensic investigation workbench |
| `GET /envelopex/{uid}/body-sandbox` | `artifacts.view` + case access | Isolated zero-script HTML iframe document |
| `POST /envelopex/{uid}/reprocess` | `analysis.run` | Re-run parsing pipeline and update submission |
| `POST /envelopex/{uid}/assign` | `cases.assign` | Assign investigation analyst |
| `POST /envelopex/{uid}/flag` | `cases.update` (+ `iocs.create` optional) | Flag indicator artefact & optionally sync to IOCVault |
| `POST /envelopex/{uid}/verdict` | `cases.update` (`cases.close`/`reopen` on state transition) | Update verdict, classification, severity, and resolution history |
| `POST /envelopex/{uid}/notes` | `cases.update` | Add `internal` or `report_visible` investigation note |
| `POST /envelopex/{uid}/tags` | `cases.update` | Update submission tags |
| `POST /envelopex/{uid}/enrich` | `enrichment.run` | Explicit analyst-confirmed external indicator lookup |
| `POST /envelopex/{uid}/report` | `reports.generate` | Create immutable versioned forensic report snapshot |
| `GET /envelopex/reports/{reportUid}/export` | `reports.export` | Export immutable HTML or PDF report |
| `GET /envelopex/attachment/{attUid}/download` | `artifacts.download` | Authorized download of quarantined attachment bytes |
| `GET /envelopex/enterprise` | `cases.read` | Trusted relays, taxonomy, reporter portal, connectors & webhooks |
| `POST /envelopex/report-phishing` | `analysis.run` | Employee phishing report intake with auto-case creation |
| `POST /envelopex/enterprise/{relays,taxonomy,connectors,webhooks}` | `settings.manage` / `enrichment.configure` | Enterprise governance configuration |
