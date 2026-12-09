# ADR-0015: A Turborepo monorepo: Go in packages/ and apps/, joined by go.work

**Status:** Proposed

## Context

The repository grew three languages of deliverables: the Go SDK and engine,
the Go CLI, TypeScript packages (the CLI client and the Bun install
scanner) and now a documentation site. Until here the Go module sat at the
root, the TypeScript code in `integrations/` with its own toolchain file,
and the Makefile drove each by hand. One task runner over both languages
gives one `test`/`lint`/`build` entry point, caching, and `--affected` runs.

Turborepo (2.11) runs Go natively, behind
`futureFlags.experimentalGoWorkspaces`: it reads the root `go.work` and
treats each module listed there as a package, next to the Bun workspaces.

## Decision

```
go.work                  use ./packages/fastvuln ./apps/cli
turbo.json               experimentalGoWorkspaces, experimentalTaskCommand
package.json             Bun workspaces: packages/client, packages/bun-scanner, apps/docs-web
packages/fastvuln/       Go module github.com/NSXBet/fastvuln/packages/fastvuln
packages/client/         fastvuln-client (TypeScript)
packages/bun-scanner/    @nsxbet/fastvuln-bun-scanner (TypeScript)
apps/cli/                Go module github.com/NSXBet/fastvuln/apps/cli (binary: cmd/fastvuln)
apps/docs-web/           the documentation site (VitePress, static, no third-party requests)
```

- **The publisher stays in the SDK module** (`packages/fastvuln/cmd/fastvuln-build`).
  It drives the engine through `internal/fst`, `internal/osvbuild` and
  `internal/pkg/osvhttp`, and Go refuses an `internal` import from another
  module. Moving it to `apps/` would mean exporting the engine internals
  (ADR-0014 keeps them private on purpose) or a third module holding them,
  with its own tags. Benchmarks and examples stay with it for the same
  reason.
- **The CLI is its own module on the public SDK only.** That keeps it honest:
  it can do nothing an embedding program cannot. Its tests install
  `testdata/check.bundle`, a copy of the SDK test fixture that a test in
  `packages/fastvuln/internal/fixture` keeps byte-equal; they validate
  `--json` against `docs/schema` with their own copy of the schema helper.
- **`apps/cli/go.mod` replaces the SDK with `../../packages/fastvuln`** until
  the SDK has a tag. `go install …@version` refuses a module with a
  `replace`, so the first release tags `packages/fastvuln/vX.Y.Z`, then drops
  the replace and requires that version before tagging `apps/cli/vX.Y.Z`.
  GoReleaser builds from the workspace and is unaffected.
- **Turbo task commands per Go module** (`turbo.json` in each) run
  `go test -race` and golangci-lint; the root defaults would run `go vet`
  only. The root `go-workspace` package runs nothing.
- **Tool versions in the root `mise.toml`** (Go, golangci-lint, Bun); turbo
  is a pinned dev dependency, run with `bunx turbo`.

## Consequences

- Go import paths gain `/packages/fastvuln`:
  `github.com/NSXBet/fastvuln/packages/fastvuln/lockfile`. Nothing is
  tagged yet, so no user breaks. A vanity path (Go 1.25 reads a subdirectory
  from the `go-import` meta tag) could restore a short path later; that
  needs a domain, an owner decision.
- Git tags are per module: `packages/fastvuln/v…` and `apps/cli/v…`.
- Every `turbo run` needs `go` on `PATH`, even for TypeScript-only tasks.
- The feature is experimental and may change; the rollback is a
  `package.json` per Go module whose scripts call `go`, with the flag off.

## Alternatives

- **Keep the Go module at the root, TypeScript in `packages/`.** Shortest
  import path, one tag. Turbo would see a single Go package covering
  everything, so no per-app caching or `--affected`.
- **A third module for the engine at the repository root (`internal/`),
  importable by every module under `github.com/NSXBet/fastvuln/`.** Lets the
  publisher move to `apps/`, at the price of a module cycle with the SDK and
  three coordinated tags per release.
