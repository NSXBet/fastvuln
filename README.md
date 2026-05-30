# fastvuln

Answer **"is this package vulnerable?"** from a few MB of RAM — in-process,
deterministic, no network on the hot path — built from the public
[OSV.dev](https://osv.dev/data) dataset.

fastvuln ships **two independent engines**. They answer different questions and
trade off differently. Pick the one that fits, or run both side by side — they
share the same OSV source and build tooling but neither depends on the other.

## Two engines, side by side

| | **FST** (range-aware) | **Bloom** (name-only) |
|---|---|---|
| API | `engine.IsKnownVulnerable(shard, pkg, version)` | `filter.MayContain(shard, pkg)` |
| Answers | is *this exact version* vulnerable? | has *this package name* ever appeared in an advisory? |
| Determinism | exact — zero false positives, zero false negatives | zero false negatives, tunable false-positive rate (default 0.1%) |
| Version-aware | **yes** — evaluates OSV version ranges | no — package name only |
| Coverage | 100% of advisories (ranges **and** enumerated versions) | 100% of advisory package *names* |
| npm footprint | ~8.5 MB heap · 6.2 MB on disk | ~0.4 MB on disk |
| Per query | one FST walk + interval check — sub-µs | one bitset probe — ~20 ns |
| Build CLI / artifact | `cmd/fastvuln-fst` → `fastvuln-fst-bundle` | `cmd/fastvuln-bloom` → `fastvuln-bloom-snapshot` |

### Which one?

- **You need a precise verdict for a specific version** (gate an install, a CI
  check, an admission controller) → **FST**. One deterministic yes/no for
  `(name, version)`, no second lookup needed.
- **You need the smallest possible "is this even worth checking?" pre-filter**,
  and a rare false "maybe" is acceptable because a real scanner sits behind it →
  **Bloom**. ~0.4 MB for npm, ~20 ns per probe, a `false` is a hard proof of
  "not in this snapshot".
- **Both**: put the bloom in front as a tiny negative cache, and consult the FST
  only when you need the version-precise answer. The two engines are
  independent — see [ADR-0006](docs/adr/0006-bloom-and-fst-independent.md) and
  [ADR-0001](docs/adr/0001-two-engines.md).

The fundamental difference: a bloom answers *"is this **name** in any
advisory?"*. The FST answers *"is the specific **version** I'm about to install
affected?"* — including the ~92% of advisories that describe vulnerable
*ranges* rather than enumerating versions. If you only need the name-level
signal, the bloom does it in a tenth of the RAM.

## Quick start

Both engines load a prebuilt artifact (see [Run your own worker](#run-your-own-worker))
or build in-process from OSV.

### FST — precise `(name, version)` verdict

```go
import (
    "context"
    "time"

    "github.com/NSXBet/fastvuln/internal/fst"
)

engine, err := fst.Open(ctx, fst.Config{
    Shards:          []string{"npm"},
    RefreshInterval: 5 * time.Minute, // background re-fetch + atomic swap
}, &fst.FileBundleSource{Path: "/var/cache/fastvuln/bundle.tar.gz"})
if err != nil {
    panic(err)
}
defer engine.Close()

if engine.IsKnownVulnerable("npm", "lodash", "4.17.20") {
    // block the install / fail the check
}
```

### Bloom — tiny name-only pre-filter

```go
import (
    "os"

    "github.com/NSXBet/fastvuln/filter"
)

snap, _ := os.Open("/var/cache/fastvuln/snapshot.bin")
f, err := filter.ReadFrom(snap) // snapshot.bin from the bloom pipeline
if err != nil {
    panic(err)
}

switch maybe, err := f.MayContain("npm", "lodash"); {
case err != nil:        // e.g. filter.ErrShardNotLoaded — shard wasn't built
case !maybe:            // definitely clean — skip the slow path entirely
default:                // maybe vulnerable — go ask the FST or a real scanner
}
```

To build a bloom in-process from live OSV instead of loading a snapshot, use
`fastvuln.Build(ctx, fastvuln.BuildConfig{...}, &fastvuln.OSVHTTPSource{...})`.

Both engines start a background goroutine that re-fetches and atomically swaps
the snapshot on `RefreshInterval`; readers never block. `BundleSource` /
`SnapshotStore` are the swappable distribution pieces — today the recommended
path is to download the artifact out-of-band (CI job, sidecar, init container)
and point the file source at it.

## How we know it works

`make validate` builds **both** engines from the real OSV dump and checks each
engine's core guarantee against ground truth derived straight from the records
(every affected package name; every explicitly-enumerated affected version).
Most recent npm run:

| Engine | Check | Result |
|---|---|---|
| bloom | zero false negatives | **0 / 216,643** affected names missed |
| bloom | false-positive rate | observed **0.00098** vs 0.001 target (2,000,000 non-members) |
| fst | exact recall (affected versions → vulnerable) | **0 / 34,719** enumerated affected versions missed |
| fst | safe-version exclusion (a published `fixed` → *not* vulnerable) | **0 / 150** single-range fixed versions wrongly flagged |
| fst | differential vs an independent oracle | **0 / 486,353** queries disagreed (**28,255** were safe/out-of-range) |
| fst | no false positives (unknown packages) | **0 / 200,000** random non-advisory queries flagged |
| fst | determinism | **0 / 34,719** repeated queries disagreed |

Both directions are covered: affected versions are flagged, and *not-affected* inputs —
unknown packages, **and known-vulnerable packages queried at a safe version** — are not.

Re-run with `make validate` (override the ecosystem via `VALIDATE_ECO=PyPI`), or
trigger the `validate-engines` workflow, which uploads the report as the
`fastvuln-validation-report` artifact. The harness exits non-zero on any
violation, so it doubles as a regression gate.

## FST footprint (measured)

All numbers measured with `fst_ranges` mode (npm + 43 shards loaded in one Go
process):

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

The bloom is name-only, so its footprint tracks distinct vulnerable *names*, not
ranges — ~0.4 MB serialized for npm's 216,643 names at a 0.1% false-positive
rate. That ~15× gap is the price of the FST's version precision and determinism.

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
| **The FST engine** (range-aware) | [`docs/fst.md`](docs/fst.md) |
| **The bloom engine** (name-only) | [`docs/bloom.md`](docs/bloom.md) |
| **How it works** (mechanics) | [`docs/how-it-works.md`](docs/how-it-works.md) |
| **Why it's built this way** | [`docs/why.md`](docs/why.md) |
| **Benchmarks** | [`docs/benchmarks.md`](docs/benchmarks.md) |
| **Deployment** | [`docs/deployment.md`](docs/deployment.md) |
| **Specific decisions** | [`docs/adr/`](docs/adr/) |

## Run your own worker

**Two index pipelines run side by side as independent options.** Each has its
own pair of GitHub Actions (full rebuild + incremental delta) and its own
artifact:

| | **FST** | **Bloom** |
|---|---|---|
| Full workflow | `build-fst-full` | `build-bloom-full` |
| Delta workflow | `build-fst-delta` | `build-bloom-delta` |
| Artifact | `fastvuln-fst-bundle` (`bundle.tar.gz`) | `fastvuln-bloom-snapshot` (`snapshot.bin`) |

For **each** pipeline:

- **`build-*-full`** — full rebuild from the OSV ZIP. Weekly (Sun 03:00 UTC) + manual.
- **`build-*-delta`** — incremental from `modified_id.csv`, runs every 10
  minutes. If OSV reports no changes since the last cursor, the run is a no-op:
  the previous artifact stays current and no new one is uploaded. Each run posts
  a markdown summary into the GitHub Actions step summary (per-shard counts,
  before/after cursor, applied vs no-op).

The bloom delta is append-only — a package name that ever had an advisory stays
flagged, so adding can never introduce a false negative. The fixed-size bitset's
false-positive rate drifts up slightly as names accrue, so the weekly
`build-bloom-full` re-sizes the filter for the current cardinality while the
10-minute delta keeps it fresh in between.

Test either pipeline locally with `act`:

```bash
make act-build-fst      make act-build-bloom    # full rebuild
make act-delta-fst      make act-delta-bloom    # incremental delta
```

> Bootstrap order (per pipeline): trigger `build-*-full` once first (manual
> `workflow_dispatch`) — the delta job needs a prior artifact to apply against.
> After that the schedule does the rest. The two pipelines are fully isolated:
> they never read each other's artifacts (distinct names).
