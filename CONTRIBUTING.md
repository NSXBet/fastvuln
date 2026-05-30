# Contributing

## Dev loop

```bash
mise install
make bootstrap
make ci
```

`make ci` is the contract — it's what CI runs. If `make ci` is green locally, the PR
will go green.

## Useful targets

- `make lint` — golangci-lint + go vet
- `make test` — `go test -race`
- `make test-property` — property tests (`-tags=property`)
- `make bench` — write `bench/latest.txt`
- `make bench-compare` — diff vs `bench/main.txt`
- `make validate` — prove the engine against the real OSV catalog (recall + negatives)
- `make ram-compare` — compare candidate in-memory layouts on the npm shard

## Style

- Go formatted by `gofumpt` (run via `make fmt`).
- No `Co-Authored-By` trailers on commits.
- No deps added to the core `go.mod` without a strong reason.
