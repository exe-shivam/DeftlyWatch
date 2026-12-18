# Attribution & Contribution Record

## Upstream Origin

**DeftlyWatch** is a derivative infrastructure monitoring product developed by **Shivam Jaiswal** at **Deftly Solutions** (`https://github.com/exe-shivam/DeftlyWatch`), derived from **Lookout** (`https://github.com/jsdosanj/lookout`, commit `b65deb4fe89427118011d827dad32966243da010`) created by **Jasvant Dosanjh (`@jsdosanj`)** under the Apache License 2.0.

## Distinction of Authorship

- **Upstream Lookout Components (Jasvant Dosanjh / `@jsdosanj`):**
  - Core host collectors (`internal/collect/*`)
  - SQLite store & alert engine foundation (`internal/store/*`, `internal/alert/*`)
  - Authentication, TOTP MFA, OAuth, CSRF & RBAC (`internal/auth/*`)
  - Active checks & custom plugins (`internal/check/*`, `internal/plugin/*`)
  - Baseline control plane & agent CLI (`cmd/lookout-*`, `internal/server/*`, `internal/agent/*`)
- **Modified Upstream Components (Shivam Jaiswal / Deftly Solutions):**
  - Marked with prominent modification notices at the top of each modified upstream file.
- **New DeftlyWatch Components (Shivam Jaiswal / Deftly Solutions):**
  - Per-agent mTLS CA & certificate lifecycle (`internal/mtls/*`)
  - Replay protection, SHA-256 agent token hashing, rotation & revocation (`internal/store/agents.go`, `internal/replay/*`)
  - Persistent audit events, maintenance windows, fleet grouping/tags, escalation & incident timeline (`internal/audit/*`, `internal/maintenance/*`, `internal/fleet/*`, `internal/incident/*`)
  - Versioned REST API & rate limiting (`internal/api/*`)
  - DeftlyWatch UI, theme support, onboarding & documentation (`internal/server/*`, `docs/*`)
