# Installation Guide — DeftlyWatch

## Requirements
- **Go `1.26+`** (verified on `go1.27.5`) OR **Docker `24+` with Compose v2**

## Build from Source

```bash
git clone https://github.com/exe-shivam/DeftlyWatch.git
cd DeftlyWatch
go build -o deftlywatch-server ./cmd/lookout-server
go build -o deftlywatch-agent ./cmd/lookout-agent
```

## Cross-Platform Binaries

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o dist/deftlywatch-server-linux-amd64 ./cmd/lookout-server
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o dist/deftlywatch-agent-linux-amd64 ./cmd/lookout-agent
```
