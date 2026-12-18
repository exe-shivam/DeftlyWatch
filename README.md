# DeftlyWatch

> **Complete infrastructure visibility. Clear operational decisions.**

Developed and maintained by **Shivam Jaiswal** at **Deftly Solutions** (`https://github.com/exe-shivam/DeftlyWatch`), derived from **Lookout** (`https://github.com/jsdosanj/lookout`, Apache License 2.0, by Jasvant Dosanjh `@jsdosanj`).

---

## How DeftlyWatch Differs from Upstream Lookout

DeftlyWatch preserves Lookout's Go-first, minimal-dependency, outbound-only, shell-free agent architecture while adding production-grade security, durability, incident lifecycle, fleet management, and REST APIs:

- **Per-Agent Security & mTLS (`internal/mtls`, `internal/replay`, `internal/store/agents.go`):**
  - SHA-256 hashed agent tokens on disk (eliminating raw token storage), plus `RotateToken` and `RevokeAgent`.
  - Internal ECDSA P-256 Certificate Authority (`internal/mtls`) for X.509 client cert issuance, validation, rotation, and revocation.
  - Timestamp + nonce replay protection (`X-DeftlyWatch-Timestamp`, `X-DeftlyWatch-Nonce`) on agent reports.
- **Incident & Maintenance Lifecycle (`internal/incident`, `internal/maintenance`):**
  - Durable SQLite incident records with duplicate prevention, escalation levels, and immutable timelines.
  - Scheduled maintenance windows (`dw_maintenance_windows`) that silence alerts for targeted hosts or groups.
- **Fleet Organization & Restorable Storage (`internal/fleet`, `internal/store/backup.go`, `internal/audit`):**
  - Host groups, environments, labels, search/filtering, and fleet health summaries.
  - SQLite `PRAGMA integrity_check`, online `VACUUM INTO` backups, and formula-safe CSV/JSON exports.
  - Persistent SQLite audit trail (`dw_audit_events`) with automatic secret redaction.
- **Versioned REST API (`internal/api`):**
  - Bearer API key auth (`dw_live_...` SHA-256 hashed), RBAC (`viewer`, `operator`, `admin`), rate limiting, and 1 MB request size caps.

---

## Quickstart (Docker Compose)

```bash
git clone https://github.com/exe-shivam/DeftlyWatch.git
cd DeftlyWatch

LOOKOUT_TOKEN="$(openssl rand -hex 16)" \
LOOKOUT_ADMIN_EMAIL="admin@deftly.solutions" \
LOOKOUT_ADMIN_PASSWORD="a-strong-password" \
  docker compose up -d
```

Open `http://127.0.0.1:8080`. See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) for TLS reverse proxy setup, [`docs/AGENT_SETUP.md`](docs/AGENT_SETUP.md) for agent enrollment, and [`docs/TESTING.md`](docs/TESTING.md) for running tests.

## License & Attribution

Licensed under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE)).
See [`docs/THIRD_PARTY_NOTICES.md`](docs/THIRD_PARTY_NOTICES.md) and [`docs/ATTRIBUTION.md`](docs/ATTRIBUTION.md) for full upstream attribution to Jasvant Dosanjh (`@jsdosanj`) and `jsdosanj/lookout`.
