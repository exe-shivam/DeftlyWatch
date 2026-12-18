# DeftlyWatch Architecture

> **Tagline:** Complete infrastructure visibility. Clear operational decisions.

**DeftlyWatch** (by **Deftly Solutions**, maintained by **Shivam Jaiswal**) preserves the Go-first, minimal-dependency, outbound-only agent architecture of **Lookout** (`jsdosanj/lookout`) and extends it with distinct, modular packages for enterprise-grade security, durable SQLite operations, fleet management, incident lifecycle, and a versioned REST API.

---

## Module Boundaries

```text
+-------------------------------------------------------------------+
|  Binaries: cmd/deftlywatch-server  |  cmd/deftlywatch-agent       |
|  (Compatibility aliases: cmd/lookout-server, cmd/lookout-agent)   |
+-------------------------------------------------------------------+
            |                                       |
+-------------------------------+   +-------------------------------+
| Control Plane & Web UI        |   | Outbound-Only Agent           |
| - internal/server (UI + SSR)  |   | - internal/agent (mTLS/HMAC)  |
| - internal/api (REST v1 + RL) |   | - internal/collect (no shell) |
| - internal/auth (RBAC + MFA)  |   +-------------------------------+
+-------------------------------+
            |
+-------------------------------------------------------------------+
|  Domain & Security Packages (`internal/`)                         |
|  - internal/mtls        : Internal CA, X.509 issuance, rotation   |
|  - internal/replay      : Timestamp + nonce replay window         |
|  - internal/audit       : Persistent SQLite audit trail           |
|  - internal/maintenance : Scheduled maintenance silencing windows |
|  - internal/fleet       : Host groups, tags/labels, policy eval   |
|  - internal/incident    : Persistent timeline, escalation, dedupe |
|  - internal/alert       : Rule engine, SSRF-safe delivery, SMTP   |
|  - internal/store       : SQLite migrations, metrics, backup/int  |
+-------------------------------------------------------------------+
```

## Storage Evaluation (SQLite vs PostgreSQL)

Per Phase B evaluation: DeftlyWatch retains embedded pure-Go SQLite (`modernc.org/sqlite`) with WAL mode, versioned schema migrations, configurable retention sweeps, `VACUUM INTO` / online backup & integrity checks (`PRAGMA integrity_check`), and CSV/JSON export. For single-control-plane deployments (hundreds of hosts at 30–60s intervals), SQLite avoids external database operational overhead while remaining durable and backup-friendly.
