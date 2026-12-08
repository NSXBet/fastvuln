# Contributing

## Dev loop

```bash
mise install                       # Go, golangci-lint (.tool-versions)
(cd integrations && mise install)  # Bun, for the TypeScript workspace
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
- `make test-ts` — tests and typecheck of `integrations/` (`fastvuln-client`
  and the Bun security scanner); part of `make ci`
- `make run-embed` — run `examples/embed`, the SDK embedded in a program
- `make compare` — `fastvuln scan` vs `osv-scanner --offline` on
  `bench/compare/corpus`; downloads both databases (see docs/benchmarks.md)
- `make release-snapshot` — build every release archive into `dist/` (GoReleaser,
  nothing published)

## Layout

- The root module is the SDK (`fastvuln`, `vulndb`, `localdb`, `lockfile`,
  `stream/...`); `cmd/fastvuln` is the consumer CLI and `cmd/fastvuln-build`
  the publisher. ADR-0014 says what is public and why.
- `integrations/` is a Bun workspace: `client` (typed client for the CLI) and
  `bun` (the Bun security scanner built on it).

## Style

- Go formatted by `gofumpt` (run via `make fmt`).
- No `Co-Authored-By` trailers on commits.
- No deps added to the core `go.mod` without a strong reason.
