# Testing Guide — DeftlyWatch

## Verification Commands

```bash
gofmt -l .
go vet ./...
go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./...
```

## Cross-Platform Build Check

```bash
for os in linux darwin windows; do
  for arch in amd64 arm64; do
    GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build ./cmd/lookout-server
    GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build ./cmd/lookout-agent
  done
done
```
