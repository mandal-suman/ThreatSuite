# ThreatSuite — Backup, Restore & Integrity Operations

## What Must Be Backed Up
1. **Database (MySQL / MariaDB InnoDB)** — consistent snapshot via `mysqldump --single-transaction --routines --triggers`.
2. **Quarantined Evidence (`storage/quarantine/`)** — raw immutable artifacts referenced by `artifacts.storage_key`.
3. **Organization Assets (`storage/org_logos/`)** — tenant branding assets outside webroot.
4. **Encryption Key Material (`.env` `APP_ENCRYPTION_KEY`)** — store **separately** from database and evidence archives.

## Integrity & Health Commands
- `php bin/verify-evidence.php --limit=100` — recomputes SHA-256 against intake digests without mutating originals.
- `php bin/verify-audit.php` — verifies append-only `prev_hash` / `event_hash` chain integrity across all scopes.
- `php bin/worker.php --limit=20 --queue=default` — processes queued platform jobs and records worker heartbeats.
- `GET /admin/health` — displays secret-free `healthy` / `degraded` / `unhealthy` / `not_configured` status.

## Restore Order & Verification Drill
1. Provision clean MySQL/MariaDB database and restore the SQL dump.
2. Restore `storage/quarantine/` and `storage/org_logos/` with non-executable permissions outside `public/`.
3. Restore `.env` with the matching `APP_ENCRYPTION_KEY` from separate secure custody.
4. Run `php bin/migrate.php status` and confirm schema version matches.
5. Run `php bin/verify-evidence.php --limit=500` and confirm zero mismatches/missing files.
6. Run `php bin/verify-audit.php` and confirm `valid: true`.
7. Record drill date, operator, and verification output.
