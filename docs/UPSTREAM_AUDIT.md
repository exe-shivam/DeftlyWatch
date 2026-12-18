# Upstream Forensic Audit — `jsdosanj/lookout`

- **Audit Date:** 2026-12-18
- **Upstream Repository:** `https://github.com/jsdosanj/lookout`
- **Upstream Commit SHA:** `b65deb4fe89427118011d827dad32966243da010` (`main`)
- **Original Author:** Jasvant Dosanjh (`@jsdosanj`)
- **License:** Apache License 2.0 (`LICENSE`)

---

## 1. Architecture Summary

Lookout is a Go (`go 1.26` in `go.mod`) client-server infrastructure monitoring application with three binaries and twelve internal packages:

- **`cmd/lookout-server`**: Control plane HTTP server (`net/http`), HTML templates, SQLite persistence, auth/RBAC, and alert engine.
- **`cmd/lookout-agent`**: Outbound-only host telemetry agent (`exec.Command` with fixed arguments, zero shell invocation) collecting CPU, RAM, disk, load, packages, services, and shipping reports on a timer.
- **`cmd/lookout-demo`**: Static demo generator for `./docs`.
- **`internal/collect`** (+ `envelope`, `exec`, `identity`, `inventory`, `posture`, `scheduler`, `shipper`, `software`, `spool`): Cross-platform collectors (`sys_linux.go`, `sys_darwin.go`, `sys_windows.go`, `sys_unix.go`).
- **`internal/store`**: SQLite (`modernc.org/sqlite`, pure Go, no cgo) store for servers, 14-day retention samples, health config, and alert acks; plus JSON-file `AgentStore` for per-agent credentials and TOFU hostname pins.
- **`internal/auth`**: Email+password (`bcrypt`), TOTP MFA, Google/GitHub OAuth, sessions, CSRF synchronizer tokens, brute-force login/MFA throttles, and RBAC (`owner`, `admin`, `operator`, `viewer`).
- **`internal/alert`**: Rule store, alert evaluation with flap-damping, SSRF-guarded webhook/Slack/Teams delivery (`safeclient.go`, `ssrf.go`), SMTP email, and in-memory `Recorder`.
- **`internal/check` & `internal/plugin`**: TCP/HTTP active checks and Nagios-style custom check plugins.
- **`internal/server`**: `http.ServeMux` routing, security headers, dashboard views, JSON API (`/api/v1/servers`, `/api/v1/agents/enroll`, `/api/v1/agents/report`).

---

## 2. Dependency & License Inventory

| Dependency (`go.mod`) | Version | License | Notes |
|---|---|---|---|
| `golang.org/x/crypto` | `v0.53.0` | BSD-3-Clause | Used for `bcrypt` password hashing. |
| `modernc.org/sqlite` (+ `libc`, `mathutil`, `memory`, `go-humanize`, `uuid`, `go-isatty`, `go-strftime`, `bigfft`, `golang.org/x/sys`) | `v1.53.0` | BSD-3-Clause / MIT | Pure-Go embedded SQLite driver. |

- **Copyright Headers:** `grep -rn -i "copyright" cmd/ internal/` returned 0 embedded file headers; repository-wide Apache-2.0 license is declared in `LICENSE`.
- **Frontend Assets:** `internal/server/templates.go` references `https://cdn.jsdelivr.net` for Chart.js; `site/` contains Astro static docs.

---

## 3. Security, Reliability & Functional Gaps Identified

1. **Raw Agent Tokens Stored on Disk (`internal/store/agents.go:35`):** `Agent.TokenHash` actually stores the raw hex token in `lookout-agents.json` (`0600`) rather than a cryptographic SHA-256 hash.
2. **No Agent Token Rotation or Revocation:** Enrolled agents cannot rotate or revoke credentials without manually editing `lookout-agents.json`.
3. **No Replay Protection on Agent Reports (`POST /api/v1/agents/report`):** Reports do not carry a signed/validated timestamp + nonce window, allowing captured bearer payloads to be replayed within the session.
4. **No Per-Agent mTLS:** As documented in `docs/manual/security-privacy.md`, transport relies on bearer tokens over a TLS reverse proxy; no internal CA, client certificate issuance, validation, or rotation exists.
5. **In-Memory Alert Activity & Partial Incident Lifecycle:** `alert.Recorder` is lost on restart; no scheduled maintenance windows, no escalation policy store, no host grouping/tags/labels, and limited REST API endpoints (only `GET /api/v1/servers`, `POST /api/v1/agents/enroll`, `POST /api/v1/agents/report`).
6. **External CDN in CSP (`internal/server/server.go:85`):** CSP allows `'unsafe-inline'` and `https://cdn.jsdelivr.net`.
7. **Formatting & CI Gaps:** `gofmt -l .` fails on `internal/auth/oauth.go` and `internal/collect/report.go`. No PR/push CI workflow exists (`.github/workflows/release.yml` runs only on `v*` tags).
