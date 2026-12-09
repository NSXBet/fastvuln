# fastvuln

Deterministic **`(package, version) → vulnerable?`** lookup — fully in memory,
sub-µs, no network on the hot path — built from the complete public
[OSV.dev](https://osv.dev/data) catalog.

## What it does

A Go SDK and CLI that answer, offline, whether a package version is
vulnerable or malicious:

```sh
fastvuln sync                       # download the database (at most once an hour)
fastvuln check npm lodash 4.17.20   # one version
fastvuln scan --strict --sync .     # the lockfiles under a directory, syncing first when due
fastvuln service install            # keep the database current: every 10 minutes, in the background
fastvuln status                     # how old the data is (publisher) and the last sync (this machine)
fastvuln stats                      # syncs and checks: durations, blocks, data age
```

`scan` reads package-lock.json, bun.lock, pnpm-lock.yaml, yarn.lock, go.mod,
uv.lock, poetry.lock and requirements.txt (pinned lines), and skips
`node_modules`, `vendor` and virtualenvs. Exit codes of `check` and `scan`:
0 clean, 1 a vulnerable or malicious package, 2 no answer (no database, a
stale one, one without an ecosystem the lockfiles use, an unreadable
lockfile). An ecosystem fastvuln does not support or a range in
requirements.txt is reported but clean unless `--strict`. `--json` follows
[`docs/schema/check-output.v1.json`](docs/schema/check-output.v1.json).

A database the publisher has not confirmed for 2 hours is stale, and stale
is no answer (`--max-age`). The publisher confirms it every 10 minutes.

The same in Go, for a tool that wants it built in (see [Quick start](#quick-start)),
and in front of installs, where a malicious package does its damage. Every
hook refuses malware, high and critical vulnerabilities, and a missing or
stale database, and syncs first when the database is due:

| Manager | Hook |
|---|---|
| Bun | [`@nsxbet/fastvuln-bun-scanner`](packages/bun-scanner), Bun's security scanner API |
| pnpm | `fastvuln hook install pnpm` (a global pnpmfile) |
| Poetry | `fastvuln hook install poetry` (a plugin) |
| npm, pip, uv | `fastvuln npm …`, `fastvuln pip …`, `fastvuln uv …`: check, then run the real tool (about 2 ms when nothing is installed) |

`make e2e` runs each of them against a local registry, index and database:
fresh, stale and missing, with a working and a failing sync.

- **Version-precise.** Evaluates the queried version against OSV's vulnerable
  *ranges* with a per-ecosystem semver comparator — not just "has this name ever
  had an advisory?".
- **Deterministic.** Zero false positives **and** zero false negatives within the
  snapshot's cursor. `Check` returning `VerdictNotVulnerable` is trustworthy
  enough to gate an install; `VerdictVulnerable` needs no second lookup.
- **100% advisory coverage**, including the ~92% of advisories that describe
  *ranges* rather than enumerating versions — and with **no package-registry
  dependency** (a version published after the build is still judged correctly).
- **A few MB of RAM**, in-process, no locks on the hot path.

The engine is a per-shard [vellum](https://github.com/blevesearch/vellum) FST
mapping package name → a packed list of vulnerable version ranges. Why an FST and
not a bloom filter or another compact probabilistic structure — none of which can
answer the version question over the full catalog without a registry (which
reintroduces false negatives) — is recorded in
[`docs/adr/0001-fst-engine.md`](docs/adr/0001-fst-engine.md).

## Footprint (measured, `fst_ranges` mode)

npm + 43 shards loaded in one Go process:

| Loaded shards | Ranges | HeapAlloc | Serialized |
|---|---:|---:|---:|
| `npm` only | 247,147 | 8.45 MB | 6.19 MB |
| `PyPI` only | 753,611 | 9.03 MB | 6.53 MB |
| `Go` only | 12,412 | 0.57 MB | 0.21 MB |
| **`npm` + `PyPI` + `Go` combined** | **1,013,170** | **17.55 MB** | **12.93 MB** |
| All 18 **language** ecosystems (Maven, Cargo, NuGet, RubyGems, …) | 2,666,611 | **43.6 MB** | 25.8 MB |
| All 44 (adds **distros**: Ubuntu, Debian, Alpine, RHEL, …) | 80,417,003 | 1,253.87 MB | 731.91 MB |

The all-44 number is dominated by Ubuntu (62 M ranges, 1.025 GB by itself) —
distros enumerate every binary-package version explicitly per release. For
language-only workloads the production number is **~44 MB heap**; the GB-scale
row only matters if you're scanning container images. See
[`docs/benchmarks.md`](docs/benchmarks.md) for the per-shard breakdown.

## Quick start

```sh
go get github.com/NSXBet/fastvuln/packages/fastvuln
```

```go
import (
    "context"
    "os"

    "github.com/NSXBet/fastvuln/packages/fastvuln"
    "github.com/NSXBet/fastvuln/packages/fastvuln/lockfile"
)

func main() {
    ctx := context.Background()
    db, err := fastvuln.Open(fastvuln.Options{}) // ~/.cache/fastvuln
    if err != nil {
        panic(err)
    }
    // One conditional request at most once an hour; the previous database
    // keeps answering if it fails.
    _, _ = db.Sync(ctx, fastvuln.SyncOptions{})

    found, err := lockfile.Extract(ctx, ".")
    if err != nil {
        panic(err)
    }
    report, err := db.Check(ctx, found.Queries(), fastvuln.CheckOptions{})
    if err != nil {
        panic(err)
    }
    report.Skipped = found.Skipped // an unreadable lockfile makes ExitCode 2
    os.Exit(report.ExitCode()) // 0 clean, 1 findings, 2 no answer
}
```

The report is the CLI's `--json` output
([schema](docs/schema/check-output.v1.json)): one result per query, advisories
that alias each other grouped, malware never hidden behind a vulnerability,
and how fresh the database is. A runnable version is
[`examples/embed`](packages/fastvuln/examples/embed/main.go).

| Package | Use it for | Pulls in |
|---|---|---|
| [`fastvuln`](packages/fastvuln/doc.go) | sync a local database, check batches, the report | vellum, mmap |
| [`vulndb`](packages/fastvuln/vulndb) | the engine alone: `Check`/`Lookup` on a bundle, memory-mapped or refreshed in the background for a long-running service | vellum, mmap |
| [`lockfile`](packages/fastvuln/lockfile) | lockfiles of a source tree as queries | osv-scalibr extractors |
| [`localdb`](packages/fastvuln/localdb) | the on-disk database `Sync` maintains | nothing more |
| [`stream`](packages/fastvuln/stream), [`stream/oci`](packages/fastvuln/stream/oci), [`stream/s3`](packages/fastvuln/stream/s3) | publish and fetch bundle streams | S3: the AWS SDK |

The API is v0 until the first tagged release ([ADR-0014](docs/adr/0014-sdk-layout.md)).

## Repository layout

A Turborepo monorepo ([ADR-0015](docs/adr/0015-monorepo-layout.md)): Go
modules join through `go.work` (turbo's experimental Go workspaces), the
TypeScript packages through Bun workspaces.

| Path | What |
|---|---|
| [`packages/fastvuln`](packages/fastvuln) | Go module: the SDK, the engine, and the `fastvuln-build` publisher |
| [`packages/client`](packages/client) | `fastvuln-client`, a typed TypeScript client for the CLI |
| [`packages/bun-scanner`](packages/bun-scanner) | `@nsxbet/fastvuln-bun-scanner`, a Bun install security scanner |
| [`apps/cli`](apps/cli) | Go module: the `fastvuln` CLI |
| [`apps/docs-web`](apps/docs-web) | the documentation site: landing page, guides, reference (VitePress, a static build on the Vite+ core) |
| [`e2e`](e2e) | the end-to-end run: real package managers against a local registry, index and database |

```sh
bun install --frozen-lockfile
bunx turbo run test lint typecheck build   # what make ci runs
```

## How we know it works

`make validate` builds the engine from the real OSV dump and checks each
guarantee against ground truth derived straight from the records. The
`validate-engine` workflow runs it weekly for npm, PyPI, Go, Maven and NuGet and
uploads each report. Most recent npm run:

| Check | Result |
|---|---|
| exact recall (affected versions → vulnerable) | **0 / 53,520** enumerated affected versions missed |
| safe-version exclusion (a published `fixed` → *not* vulnerable) | **0 / 201** single-range fixed versions wrongly flagged |
| differential vs an independent oracle | **0 / 488,583** queries disagreed (**36,632** safe/out-of-range) |
| no false positives (unknown packages) | **0 / 200,000** random non-advisory queries flagged |
| determinism | **0 / 50,000** repeated queries disagreed |
| delta ≡ full build (secondary + compacted) | **0 / 987,364** verdicts disagreed (11,510 advisories re-added as a delta) |

The delta check matters because every published bundle after the first
`build-delta` run is a full build *plus deltas*. The other four gated
ecosystems pass the same six checks (PyPI over 1.4 M enumerated versions, Maven
657 k, NuGet 507 k).

Both directions are covered: affected versions are flagged, and *not-affected*
inputs — unknown packages **and known-vulnerable packages queried at a safe
version** — are not. Re-run with `make validate` (override the ecosystem via
`VALIDATE_ECO=PyPI`). The harness exits non-zero on any violation, so it doubles
as a regression gate.

## Benchmarks

Every way of holding npm's **complete** vulnerable-range catalog (100% of
advisories — every CVE, range-only and enumerated alike) in memory, compared by
size — the only axis that matters once full coverage is non-negotiable. The FST
engine is the smallest real option; the rest are reference points (the same
range set held naively in a Go slice/map, and the raw OSV dump held as-is). See
[`docs/adr/0001-fst-engine.md`](docs/adr/0001-fst-engine.md) for why the FST:

<!-- BENCH_TABLE_START -->
| Representation | Entries | HeapAlloc | HeapInuse | Serialized | Bytes/entry | Build (ms) | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `baseline` | — | 0.21 MB | 0.71 MB | — | — | 0 | go runtime overhead with the dataset on disk but nothing loaded (floor) |
| `fst_ranges` | 247460 ranges | 8.45 MB | 8.98 MB | 6.20 MB | 35.8 | 11062 | the engine: FST(pkg)→packed ranges blob + front-coded dicts; 216642 pkgs, 7963 versions, 219996 advisories |
| `slice_ranges` | 247460 ranges | 29.13 MB | 33.44 MB | — | 123.4 | 10650 | every vulnerable range in a flat []struct (full coverage, no lookup index) |
| `map_ranges` | 247460 ranges | 52.85 MB | 60.41 MB | — | 224.0 | 10907 | every vulnerable range in map[pkg][]struct (full coverage, naive Go map) |
| `rawjson` | 219997 records | 357.71 MB | 449.82 MB | 328.68 MB | 1705.0 | 9309 | every OSV record body in []byte — the full catalog held as-is (worst case) |
<!-- BENCH_TABLE_END -->

Reproduce with `make ram-compare`. Full methodology and all 44 OSV ecosystems
in [`docs/benchmarks.md`](docs/benchmarks.md).

## Documentation

| If you want… | Read |
|---|---|
| **How it works** (mechanics) | [`docs/how-it-works.md`](docs/how-it-works.md) |
| **Why it's built this way** | [`docs/why.md`](docs/why.md) |
| **The engine guide** | [`docs/fst.md`](docs/fst.md) |
| **Benchmarks** | [`docs/benchmarks.md`](docs/benchmarks.md) |
| **Deployment** | [`docs/deployment.md`](docs/deployment.md) |
| **Why the FST, and why not bloom/other filters** | [`docs/adr/0001-fst-engine.md`](docs/adr/0001-fst-engine.md) |
| **All design decisions** | [`docs/adr/`](docs/adr/) |

## Run your own worker

Two GitHub Actions workflows build the data and publish it to a bundle
stream (ADR-0011): an OCI registry such as GHCR when the repository variable
`FASTVULN_OCI_REPO` is set, an S3 prefix when `FASTVULN_S3_BUCKET` is set,
else a GitHub Actions artifact (`fastvuln-bundle`) for trying it out.

- **`build-full`**: full rebuild from the OSV ZIP, checked for drift against
  the live delta chain before it replaces it. Daily (03:00 UTC) + manual.
- **`build-delta`**: incremental from `modified_id.csv`, runs every 10 minutes.
  If OSV reports no changes since the last cursor, nothing new is published;
  the run only renews the live bundle's `verified_at`. Each run posts a
  markdown summary into the GitHub Actions step summary (per-shard counts,
  before/after cursor, applied vs no-op).

Both run `fastvuln-build`; consumers only need `fastvuln sync`.

Test locally with `act`:

```bash
make act-build    # build-full
make act-delta    # build-delta
```

> Bootstrap order: dispatch `build-full` once first (manual `workflow_dispatch`):
> the delta job needs a live bundle in the stream to apply against. After that
> the schedule does the rest.

## License

MIT, see [LICENSE](LICENSE). Advisory data comes from [OSV](https://osv.dev);
each source keeps its own license.
