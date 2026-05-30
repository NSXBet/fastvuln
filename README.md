# fastvuln

Deterministic `(package, version) → vulnerable?` lookup, served from a few MB
of RAM.

## What it does

A Go library and CLI that answers:

```
IsKnownVulnerable(shard, package, version) bool
```

- Deterministic — zero false positives, zero false negatives within the
  snapshot's cursor.
- Sub-µs per query, in-process, no network, no locks on the hot path.
- Range-aware engine, **100% advisory coverage**. All numbers measured
  (`fst_ranges` mode, npm + 43 shards loaded in one Go process):

  | Loaded shards | Ranges | HeapAlloc | Serialized |
  |---|---:|---:|---:|
  | `npm` only | 247,147 | 8.45 MB | 6.19 MB |
  | `PyPI` only | 753,611 | 9.03 MB | 6.53 MB |
  | `Go` only | 12,412 | 0.57 MB | 0.21 MB |
  | **`npm` + `PyPI` + `Go` combined** | **1,013,170** | **17.55 MB** | **12.93 MB** |
  | All 18 **language** ecosystems (Maven, Cargo, NuGet, RubyGems, …) | 2,666,611 | **43.6 MB** | 25.8 MB |
  | All 44 (adds **distros**: Ubuntu, Debian, Alpine, RHEL, …) | 80,417,003 | 1,253.87 MB | 731.91 MB |

  The all-44 number is dominated by Ubuntu (62 M ranges, 1.025 GB by itself)
  — distros enumerate every binary-package version explicitly per release.
  For language-only workloads the production number is **~44 MB heap**; the
  GB-scale row only matters if you're scanning container images. See
  [`docs/benchmarks.md`](docs/benchmarks.md) for the per-shard breakdown.

## What it solves

Bloom filters and similar probabilistic structures answer *"is this package
name in any advisory?"*. Callers actually need *"is the specific version I'm
about to install affected?"*.

fastvuln-FST indexes package names → vulnerable version ranges, evaluated
against the queried version using a per-ecosystem semver comparator.
Result: **100% advisory coverage** (including the ~92% range-only advisories
that materialization-based designs skip), deterministic, no registry
snapshot dependency.

## Quick start

```go
import (
    "context"
    "time"

    "github.com/NSXBet/fastvuln/internal/fst"
)

func main() {
    ctx := context.Background()

    engine, err := fst.Open(ctx, fst.Config{
        Shards:          []string{"npm"},
        RefreshInterval: 5 * time.Minute, // background goroutine, default 5m
    }, &fst.FileBundleSource{Path: "/var/cache/fastvuln/bundle.tar"})
    if err != nil {
        panic(err)
    }
    defer engine.Close()

    if engine.IsKnownVulnerable("npm", "lodash", "4.17.20") {
        // …
    }
}
```

`Open` starts a background goroutine that re-fetches the bundle every
`RefreshInterval` and atomically swaps the snapshot — readers never block.
The scheduler is `refreshLoop` in
[`internal/fst/engine.go`](internal/fst/engine.go) (default 5 min, override
via `Config.RefreshInterval`).

`BundleSource` is the only swappable piece — `FileBundleSource` reads a
local file; a `GitHubArtifactSource` for direct artifact pull is wired but
not yet implemented (Phase 3, see [`docs/deployment.md`](docs/deployment.md)).
Today the recommended path is: download the bundle out-of-band (CI job, sidecar,
init container) and point `FileBundleSource` at it.

> The package currently lives at `internal/fst/`; an external-import surface
> at `github.com/NSXBet/fastvuln/fst` will land before tagging v1.

## Benchmarks

<!-- BENCH_TABLE_START -->
| Mode | Entries | HeapAlloc | Serialized | Coverage | Notes |
|---|---:|---:|---:|---|---|
| bloom (probabilistic) | 34,539 pairs | 0.32 MB | 0.06 MB | enumerated only (8%) | 0.1% FP rate |
| FST exact pairs | 34,539 pairs | 0.76 MB | 0.38 MB | enumerated only (8%) | deterministic, range-only advisories miss |
| **`fst_ranges` (range-aware)** | **247,147 ranges** | **8.45 MB** | **6.19 MB** | **100% of 219,741 advisories** | **deterministic, this POC** |
| raw JSON (all records) | 219,742 | 356.92 MB | — | 100% | reference worst-case |
<!-- BENCH_TABLE_END -->

Measured on npm @ 2026-05-28. Reproduce with `make ram-compare`. Full
methodology and all 44 OSV ecosystems in [`docs/benchmarks.md`](docs/benchmarks.md).

## Documentation

| If you want… | Read |
|---|---|
| **How it works** (mechanics) | [`docs/how-it-works.md`](docs/how-it-works.md) |
| **Why it's built this way** | [`docs/why.md`](docs/why.md) |
| **Benchmarks** | [`docs/benchmarks.md`](docs/benchmarks.md) |
| **Deployment** | [`docs/deployment.md`](docs/deployment.md) |
| **Specific past decisions** | [`docs/adr/`](docs/adr/) |
| **Legacy bloom engine** | [`docs/legacy-bloom.md`](docs/legacy-bloom.md) |

The split is intentional: `how-it-works.md` answers *what happens at
runtime*; ADRs answer *why we chose that over the alternatives*. They don't
mix.

## Run your own worker

**Two index pipelines run side by side as independent options.** Pick the one
that matches the question you actually ask; each has its own pair of GitHub
Actions (full rebuild + incremental delta) and its own artifact.

| | **FST** (recommended default) | **Bloom** (lightweight option) |
|---|---|---|
| Question answered | `(name, version) → vulnerable?` | `name → ever in an advisory?` |
| Guarantee | deterministic, range-aware, 100% coverage | probabilistic (configurable FPR), name-only |
| npm footprint | ~8.5 MB heap / 6.2 MB serialized | ~0.4 MB serialized |
| Build CLI | `cmd/fastvuln-fst` | `cmd/fastvuln-bloom` |
| Full workflow | `build-fst-full` | `build-bloom-full` |
| Delta workflow | `build-fst-delta` | `build-bloom-delta` |
| Artifact | `fastvuln-fst-bundle` (`bundle.tar.gz`) | `fastvuln-bloom-snapshot` (`snapshot.bin`) |

For **each** pipeline:

- **`build-*-full`** — full rebuild from the OSV ZIP. Weekly (Sun 03:00 UTC) + manual.
- **`build-*-delta`** — incremental from `modified_id.csv`, runs every 10
  minutes. If OSV reports no changes since the last cursor, the run is a
  no-op: the previous artifact stays current and no new one is uploaded.
  Each run posts a friendly markdown summary into the GitHub Actions step
  summary (per-shard counts, before/after cursor, applied vs no-op).

The bloom delta is append-only — a package name that ever had an advisory
stays flagged, so adding can never introduce a false negative. Sizing is fixed
at full-build time, so the weekly `build-bloom-full` re-sizes the filter for
the current cardinality; the 10-minute delta keeps it fresh in between.

Test either pipeline locally with `act`:

```bash
make act-build-fst      make act-build-bloom    # full rebuild
make act-delta-fst      make act-delta-bloom    # incremental delta
```

> Bootstrap order (per pipeline): trigger `build-*-full` once first (manual
> `workflow_dispatch`) — the delta job needs a prior artifact to apply
> against. After that the schedule does the rest. The two pipelines are fully
> isolated: they never read each other's artifacts (distinct names).

## Bloom-based engine

The bloom-filter engine lives at `filter/` and is driven by `cmd/fastvuln`
(ops CLI: `build`/`inspect`/`query`/`serve`) and the `cmd/fastvuln-bloom`
worker (the pipeline above). It answers the name-only question at a fraction
of the RAM; the FST engine answers the `(name, version)` question and remains
the recommended default for new deployments. See
[`docs/legacy-bloom.md`](docs/legacy-bloom.md) for the full bloom engine guide.
