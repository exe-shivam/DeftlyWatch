# Baseline Test & Build Results (`jsdosanj/lookout` @ `b65deb4`)

- **Date:** 2026-12-18
- **Environment:** macOS (`darwin/arm64`), `go version go1.27.5 darwin/arm64`

| Check | Exact Command | Exit Code | Result | Notes |
|---|---|---|---|---|
| Build all packages | `go build ./...` | `0` | **PASS** | Compiled `lookout-server`, `lookout-agent`, `lookout-demo`, and all `internal/*` packages. |
| Static analysis | `go vet ./...` | `0` | **PASS** | Zero warnings. |
| Unit & integration tests | `go test ./...` | `0` | **PASS** | All 11 packages with tests passed (`alert`, `auth`, `check`, `collect`, `envelope`, `exec`, `scheduler`, `spool`, `plugin`, `server`, `store`). |
| Race detector | `go test -race ./...` | `0` | **PASS** | Zero data races detected across all 11 tested packages. |
| Formatting check | `gofmt -l .` | `0` (with stdout) | **FAIL (2 files)** | Unformatted upstream files: `internal/auth/oauth.go`, `internal/collect/report.go`. |
