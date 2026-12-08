# Contributing

## Dev loop

```bash
mise install     # Go, golangci-lint, Bun (mise.toml)
make bootstrap   # Go modules
make install     # bun install --frozen-lockfile (turbo comes from here)
make ci
```

`make ci` is the contract — it's what CI runs. If `make ci` is green locally, the PR
will go green.

## Useful targets

- `make lint` — golangci-lint on both Go modules (turbo)
- `make test` — `go test -race` and `bun test` in every package (turbo)
- `make test-property` — property tests (`-tags=property`)
- `make bench` — write `packages/fastvuln/bench/latest.txt`
- `make bench-compare` — diff vs `packages/fastvuln/bench/main.txt`
- `make validate` — prove the engine against the real OSV catalog (recall + negatives)
- `make ram-compare` — compare candidate in-memory layouts on the npm shard
- `make test-ts` — tests and typecheck of the TypeScript packages
  (`fastvuln-client`, the Bun security scanner, the docs site)
- `make run-embed` — run `examples/embed`, the SDK embedded in a program
- `make compare` — `fastvuln scan` vs `osv-scanner --offline` on
  `packages/fastvuln/bench/compare/corpus`; downloads both databases (see docs/benchmarks.md)
- `make release-snapshot` — build every release archive into `dist/` (GoReleaser,
  nothing published)

## Layout

- A Turborepo monorepo (ADR-0015). `go.work` joins the Go modules and turbo
  runs them through its experimental Go workspaces; the TypeScript packages
  are a Bun workspace.
- `packages/fastvuln` is the SDK module (`fastvuln`, `vulndb`, `localdb`,
  `lockfile`, `stream/...`), the engine under `internal/`, and the publisher
  `cmd/fastvuln-build`, which needs the engine internals. ADR-0014 says what
  is public and why.
- `apps/cli` is the `fastvuln` CLI, its own module on the public SDK. Its
  test database is `testdata/check.bundle`, which a test in
  `packages/fastvuln/internal/fixture` keeps equal to the SDK fixture
  (`go test ./internal/fixture -run CLIBundle -update` rewrites it).
- `packages/client` (typed client for the CLI) and `packages/bun-scanner`
  (the Bun security scanner built on it) are TypeScript.
- `apps/docs-web` is the documentation site: Markdown in `content/`, the
  landing page in `src/landing.ts`, built to `dist/` by `bun run build.ts`
  (`--serve` for a local preview on port 4321). Its tests check every
  internal link, the CSP and that nothing loads from another origin.

## Style

- Go formatted by `gofumpt` (run via `make fmt`).
- No `Co-Authored-By` trailers on commits.
- No deps added to the core `go.mod` without a strong reason.
