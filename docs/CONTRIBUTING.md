# Contributing to DeftlyWatch

DeftlyWatch is maintained by **Shivam Jaiswal (Deftly Solutions)** under the **Apache License 2.0** ([`LICENSE`](../LICENSE)).

## Engineering Standards
- Preserve upstream attribution in [`docs/ATTRIBUTION.md`](ATTRIBUTION.md) and [`docs/THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
- Mark modified upstream files with a prominent modification notice header.
- Never introduce shell execution (`sh -c`) in agent collectors.
- All changes must pass `gofmt -l .`, `go vet ./...`, and `go test -race ./...`.
