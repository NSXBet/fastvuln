# ADR-0014: fastvuln is an SDK first; the CLI is a thin shell over it

**Status:** Proposed

## Context

fastvuln should be embeddable: a team with its own CLI, CI tool or install
hook should get offline vulnerability and malware lookups by importing a
package, not by shelling out to our binary. Today nothing is importable:
every package lived under `internal/`, and the README's quick start imported
`internal/fst`, which Go refuses outside this module. The CLI also holds
logic a library user would need (grouping aliased findings, exit codes,
sync rate limiting, lockfile extraction).

## Decision

### Go packages (module `github.com/NSXBet/fastvuln/packages/fastvuln`)

| Package | Role | Pulls in |
|---|---|---|
| `fastvuln` | Facade. `Open(Options) (*DB, error)` on a local database (no I/O beyond creating its directory, so no context); `(*DB).Sync(ctx, SyncOptions) (*SyncResult, error)` from a stream, `(*DB).SyncFromOSV` from the OSV dumps; `(*DB).Check(ctx, []Query, CheckOptions) (*Report, error)` returning the schema-v1 report with `Report.ExitCode()`; `(*DB).Engine` for direct queries; `GroupFindings` | `vulndb`, `localdb`, `stream`, `stream/oci` |
| `vulndb` | The engine's public surface: `Engine` (`Check`, `Lookup`, `Snapshot`, `Refresh`), `Open` with a `Source` for a long-running service, `OpenDir` on a local database, `Match`, `Verdict`, `Kind`, `Severity` | MARISA trie (fbr-collections), mmap, osv-scalibr `semantic` |
| `localdb` | The on-disk database (ADR-0013) | `vulndb` |
| `stream` | Bundle streams: `Store`, `Pointer`, `Backend`, `Source` (a `vulndb.Source`) | the engine, to validate a bundle before publishing it |
| `stream/oci` | OCI registry backend (GHCR) | standard library |
| `stream/s3` | S3 backend | AWS SDK |
| `stream/streamtest` | The conformance suite a third-party `Backend` can run | |
| `lockfile` | Lockfile extraction into queries | osv-scalibr extractors |

Heavy dependencies stay in the leaf packages that need them: importing
`fastvuln` does not pull the AWS SDK or the scalibr extractors.
`TestFacadeDeps` runs `go list -deps` on the facade, `vulndb`, `localdb`,
`stream` and `stream/oci` against an allow-list.

The engine stays in `internal/fst`, and `vulndb` wraps it: `Engine` is a
struct over `*fst.Engine` with only the read methods, and the value types
(`Match`, `Verdict`, `Kind`, `Severity`, `SnapshotInfo`) are aliases. So
the builder (`ExtractedRange`, `RangeRow`, the delta API, `PackBundle`), the
row encoding, CVSS scoring and the dictionary codecs are not public API.
Building bundles from the OSV dumps is `internal/osvbuild`, reachable through
`DB.SyncFromOSV` and the pipeline commands.

Not done: an `osv` package for the dumps and the modified feed. `osvfetch`
is already importable and nothing outside the pipeline needs more; it is
renamed if a second consumer appears.

### Rules for every exported package

- No `os.Exit`, flag parsing, global loggers or printing. Logging through an
  optional `*slog.Logger` in options.
- `context.Context` first on everything that does I/O.
- Errors are sentinels or typed values for `errors.Is` / `errors.As`
  (`localdb.ErrMissing`, `stream.ErrNoPointer`, …); never strings to match.
- Options structs with useful zero values instead of long parameter lists.
- Every exported identifier documented; runnable `Example*` tests for the
  main paths (`fastvuln`, `vulndb`, `lockfile`), so `go doc` reads as a
  reference and the examples cannot rot.
- The JSON report types are the schema (`docs/schema/check-output.v1.json`);
  a golden test pins the output, and the TypeScript client validates every
  report it reads against the schema's required fields.
- Zero values are useful: an empty `SyncOptions` syncs from the public
  stream at most once an hour, an empty `CheckOptions` uses a 2 h max age.
  A negative `MinInterval` always reaches the network.

### The CLI

`cmd/fastvuln`'s `sync`, `check` and `scan` keep only flags, output
formatting and exit codes, calling the facade. `examples/embed` shows a
third-party CLI doing sync, lockfile extraction and check in about 40
lines; a module outside the repository builds it with only public imports.

### TypeScript

`integrations/bun` splits in two packages:

- a typed client (`check`, `scan`, `sync` over the binary; the schema-v1
  types; `FastvulnError` subclasses for missing binary, missing database,
  stale database, unsupported output), usable from any JS/TS tool;
- the Bun install scanner, built on the client.

A pure-TypeScript database reader (no binary) is deferred until the binary
dependency is shown to be an obstacle.

### Stability

v0 until the public release: the API can change, and changes are listed in
the release notes. The JSON report is versioned on its own
(`schema_version`) and only changes additively within a version.

## Alternatives considered

- **Keep `internal/` and only ship the binary.** Every embedding tool would
  spawn a process and parse JSON; Go users lose type safety and pay a fork
  per call. Fine as the TypeScript route, wrong for Go.
- **Export `internal/fst` as is.** It exposes the builder's internals
  (`ExtractedRange`, `RangeRow`, the delta API) as public API we would then
  have to keep stable.
- **One package for everything.** Importing it would pull the AWS SDK and
  the scalibr extractors into every embedding binary.

## Consequences

- The move is mostly renames, done before the binary split (phase 7) so
  the workflows switch once.
- The README's quick start becomes something a reader can actually run.
- Public API means review discipline: a change to an exported identifier is
  a decision, recorded in the release notes.
