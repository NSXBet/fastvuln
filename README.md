# fastvuln

Deterministic **`(package, version) → vulnerable?`** lookup — fully in memory,
sub-µs, no network on the hot path — built from the complete public
[OSV.dev](https://osv.dev/data) catalog.

## What it does

A Go library and CLI that answers:

```
IsKnownVulnerable(shard, package, version) bool
```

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
        RefreshInterval: 5 * time.Minute, // background re-fetch + atomic swap
    }, &fst.FileBundleSource{Path: "/var/cache/fastvuln/bundle.tar.gz"})
    if err != nil {
        panic(err)
    }
    defer engine.Close()

    // Check separates "clean" from "can't tell" (VerdictUnknown) — gate on
    // it, not on the bool IsKnownVulnerable. See docs/fst.md.
    if engine.Check("npm", "lodash", "4.17.20") != fst.VerdictNotVulnerable {
        // block the install / fail the check
    }
}
```

`Open` starts a background goroutine that re-fetches the bundle every
`RefreshInterval` and atomically swaps the snapshot — readers never block.
`BundleSource` is the swappable distribution piece: `FileBundleSource` reads a
local file; the recommended path is to download the bundle out-of-band (CI job,
sidecar, init container) and point the file source at it.

> The engine currently lives at `internal/fst/`; an external import surface at
> `github.com/NSXBet/fastvuln/fst` will land before tagging v1.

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

Two GitHub Actions handle the data, both publishing to artifact `fastvuln-bundle`:

- **`build-full`** — full rebuild from the OSV ZIP. Weekly (Sun 03:00 UTC) + manual.
- **`build-delta`** — incremental from `modified_id.csv`, runs every 10 minutes.
  If OSV reports no changes since the last cursor, the run is a no-op: the
  previous bundle stays current and no new artifact is uploaded. Each run posts a
  markdown summary into the GitHub Actions step summary (per-shard counts,
  before/after cursor, applied vs no-op).

Test locally with `act`:

```bash
make act-build    # build-full
make act-delta    # build-delta
```

> Bootstrap order: trigger `build-full` once first (manual `workflow_dispatch`) —
> the delta job needs a prior artifact to apply against. After that the schedule
> does the rest.
