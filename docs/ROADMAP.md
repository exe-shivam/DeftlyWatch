# DeftlyWatch Roadmap & Status Ledger

## Implemented
- Per-agent SHA-256 token hashing, rotation, and revocation (`internal/store/agents.go`).
- Internal ECDSA P-256 mTLS CA, cert issuance, validation, and rotation (`internal/mtls`).
- Timestamp + nonce replay protection (`internal/replay`, wired into `internal/agent` & `internal/server`).
- Persistent SQLite audit trail with secret redaction (`internal/audit`).
- SQLite `PRAGMA integrity_check`, `VACUUM INTO` online backup, and CSV/JSON export (`internal/store/backup.go`).
- Scheduled maintenance windows (`internal/maintenance`), fleet grouping/labels (`internal/fleet`), and durable incident lifecycle (`internal/incident`).
- Versioned REST API `/api/v1/*` with RBAC and rate limiting (`internal/api`).
- Hardened Docker Compose deployment and GitHub Actions CI.

## Partially Implemented
- **Server UI pages for new `internal/*` stores:** `/api/v1/*` endpoints are live for fleet, incidents, maintenance, and audit; dedicated SSR HTML sub-pages for those tables are backed by the API rather than standalone HTML forms.
- **API Key persistence:** `api.KeyStore` is currently in-memory per server process unless loaded at boot.

## Planned
- Persistent SQLite backing for `api.KeyStore` with UI key management.
- Full end-to-end mTLS listener flag in `cmd/lookout-server`.

## Known Limitations
- Running without a TLS reverse proxy or mTLS exposes bearer tokens and cookies on the network.
