# Contributing

## Dev loop

```bash
mise install     # Go, golangci-lint, Bun (mise.toml)
mise run bootstrap   # Go modules
mise run install     # bun install --frozen-lockfile (turbo comes from here)
mise run ci
```

`mise run ci` is the contract — it's what CI runs. If `mise run ci` is green locally, the PR
will go green.

## Useful targets

- `mise run lint` — golangci-lint on both Go modules (turbo)
- `mise run test` — `go test -race` and `bun test` in every package (turbo)
- `mise run test-property` — property tests (`-tags=property`)
- `mise run bench` — write `packages/fastvuln/bench/latest.txt`
- `mise run bench-compare` — diff vs `packages/fastvuln/bench/main.txt`
- `mise run validate` — prove the engine against the real OSV catalog (recall + negatives)
- `mise run ram-compare` — compare candidate in-memory layouts on the npm shard
- `mise run test-ts` — tests and typecheck of the TypeScript packages
  (`fastvuln-client`, the Bun security scanner, the docs site)
- `mise run run-embed` — run `examples/embed`, the SDK embedded in a program
- `mise run compare` — `fastvuln scan` vs `osv-scanner --offline` on
  `packages/fastvuln/bench/compare/corpus`; downloads both databases (see docs/benchmarks.md)
- `mise run release-snapshot` — build every release archive into `dist/` (GoReleaser,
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
  `internal/installproxy` is the opt-in install proxy (ADR-0017); one of its
  tests runs the real npm, Node, pip and uv when they are on `PATH`.
- `packages/client` (typed client for the CLI) and `packages/bun-scanner`
  (the Bun security scanner built on it) are TypeScript.
- `apps/docs-web` is the documentation site: Markdown in `content/`, the
  landing page in `src/landing.ts`, built to `dist/` by `bun run build.ts`
  (`--serve` for a local preview on port 4321). Its tests check every
  internal link, the CSP and that nothing loads from another origin.
  Pages follow [Diátaxis](https://diataxis.fr): each one is a tutorial, a
  how-to guide, reference or explanation (`group` in its front matter), and
  does only that job.

## Style

- Go formatted by `gofumpt` (run via `mise run fmt`).
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org)
  (`feat(cli): …`, `fix(sync): …`, `docs: …`); CI checks each new commit with
  `mise run commitlint` (`commitlint.config.ts`). `feat` and `fix` drive the
  next version: before 1.0 a breaking change (`feat!:`) bumps the minor.
- No `Co-Authored-By` trailers on commits.
- No deps added to the core `go.mod` without a strong reason.
