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
- `make ram-proof` — measure RAM, write `bench/ram-report.json`
- `make e2e` — docker-compose end-to-end

## Style

- Go formatted by `gofumpt` (run via `make fmt`).
- No `Co-Authored-By` trailers on commits.
- No deps added to the core `go.mod` without a strong reason. Optional integrations
  live in sub-modules (`prom/`, `fastvulnfx/`).
