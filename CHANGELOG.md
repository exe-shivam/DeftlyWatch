# Changelog

All notable changes to **DeftlyWatch** (by **Deftly Solutions**, maintained by **Shivam Jaiswal**) are documented in this file.

## [1.0.0-rc1] — DeftlyWatch (2026-12-18)

### Added (DeftlyWatch — Deftly Solutions)
- **Forensic Audit & Attribution:** Added `docs/UPSTREAM_AUDIT.md`, `docs/BASELINE_TESTS.md`, `docs/THIRD_PARTY_NOTICES.md`, `docs/ATTRIBUTION.md`, `docs/ARCHITECTURE.md`, and `docs/SECURITY_MODEL.md`.
- **Phase A — Identity & Security:** Added `internal/mtls` (ECDSA P-256 CA, issuance, verification, rotation, revocation), `internal/replay` (timestamp-skew + nonce guard), `internal/audit` (persistent SQLite audit log with secret redaction), and upgraded `internal/store/agents.go` to store SHA-256 token digests with `RotateToken`/`RevokeAgent`.
- **Phase B — Durable Storage & Backup:** Added `internal/store/backup.go` (`CheckIntegrity`, `BackupTo` via `VACUUM INTO`, `ExportSamplesCSV`, `ExportServersJSON`).
- **Phase C — Incident & Maintenance:** Added `internal/maintenance` (scheduled maintenance silencing windows) and `internal/incident` (SQLite incident lifecycle, dedupe, escalation, immutable timeline).
- **Phase D & E — Fleet & REST API v1:** Added `internal/fleet` (host groups, labels, search, summary) and `internal/api` (`/api/v1/*` with `dw_live_` API keys, RBAC, rate limiting, and 1 MB request caps).
- **Phase F & G — UI, Docker & CI:** Rebranded server/auth UI templates to DeftlyWatch, hardened `Dockerfile` and `docker-compose.yml`, and added `.github/workflows/ci.yml`.

### Upstream Base
- Derived from [`jsdosanj/lookout`](https://github.com/jsdosanj/lookout) at commit `b65deb4` (Apache-2.0).
