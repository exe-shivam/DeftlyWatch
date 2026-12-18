# DeftlyWatch Security Model & Threat Analysis

- **Product:** DeftlyWatch (Deftly Solutions)
- **Last Updated:** 2026-12-18

---

## 1. Security Architecture

1. **Outbound-Only Agent & Zero Shell:** Preserved from upstream Lookout — agents open zero inbound ports and execute fixed-argument `exec.Command` calls only.
2. **Per-Agent Identity & SHA-256 Token Hashing:** Enrolled agent tokens are hashed with SHA-256 before persistence (`lookout-agents.json` / SQLite) and compared in constant time (`subtle.ConstantTimeCompare`). Supports per-agent token rotation and revocation.
3. **Per-Agent mTLS (`internal/mtls`):** Built-in ECDSA P-256 internal CA issues short-lived client certificates bound to `AgentID` (`CommonName` / URI SAN), validates certificate chains, enforces CRL/revocation on rotation, and rejects expired/untrusted/mismatched certs.
4. **Replay Protection (`internal/replay`):** Agent reports include `X-DeftlyWatch-Timestamp` (RFC3339/Unix) and `X-DeftlyWatch-Nonce`; requests outside a +/-5 minute skew window or with a reused nonce are rejected (`401`).
5. **Authentication, RBAC & Session Hardening (`internal/auth`):** Bcrypt passwords, TOTP MFA, CSRF tokens, brute-force lockouts, `HttpOnly`/`SameSite=Lax`/`Secure` (when TLS or `DEFTLYWATCH_SECURE_COOKIES=true`) cookies, and role permissions (`owner`, `admin`, `operator`, `viewer`).
6. **SSRF & Redirect Protection (`internal/alert/ssrf.go`, `safeclient.go`):** Webhook/notification URLs block loopback, RFC1918, link-local, CGNAT, and cloud metadata IPs at resolution time and disable unsafe redirects.
7. **API Rate Limiting, Body Caps & Audit Logging (`internal/api`, `internal/audit`):** Per-IP token-bucket rate limiter, 1 MB request body cap on API/ingest endpoints, and persistent SQLite audit logs for auth, agent enrollment/rotation/revocation, maintenance windows, and incident actions.

## 2. Residual Risks

- Running `deftlywatch-server` without TLS or mTLS exposes bearer tokens and session cookies on the wire; always terminate TLS or enable mTLS in production.
- External OAuth (Google/GitHub) requires valid provider client secrets configured via environment variables.
