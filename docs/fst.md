# fastvuln — the FST engine

> fastvuln's engine answers the version-precise question
> **`IsKnownVulnerable(shard, package, version)`** deterministically — zero
> false positives, zero false negatives within the snapshot cursor — from a
> per-shard [vellum](https://github.com/blevesearch/vellum) FST that maps a
> package name to its packed list of vulnerable version ranges. Why an FST and
> not a bloom filter or another compact probabilistic structure is recorded in
> [ADR-0001](adr/0001-fst-engine.md).

**What it gives you:** a trustworthy yes/no for a *specific version* — gating an
install, a CI check, an admission controller — with no second lookup. It indexes
both OSV `affected[].ranges[].events[]` (symbolic intervals) and
`affected[].versions[]` (enumerated points), so it covers 100% of advisories,
including the ~92% that describe ranges rather than enumerating versions, with no
package-registry dependency.

## Query

```go
import (
    "context"
    "time"

    "github.com/NSXBet/fastvuln/internal/fst"
)

engine, err := fst.Open(ctx, fst.Config{
    Shards:          []string{"npm"},
    RefreshInterval: 5 * time.Minute,
}, &fst.FileBundleSource{Path: "/var/cache/fastvuln/bundle.tar.gz"})
if err != nil {
    panic(err)
}
defer engine.Close()

switch engine.Check("npm", "lodash", "4.17.20") {
case fst.VerdictVulnerable:
    // block
case fst.VerdictNotVulnerable:
    // allow
case fst.VerdictUnknown:
    // the engine can't answer — fail closed or fall back to another source
}
```

**Gate on `Check`, not `IsKnownVulnerable`.** `IsKnownVulnerable` returns
`false` both for "no advisory covers this version" and for "can't tell": no
snapshot loaded, shard not loaded, a version string the ecosystem's comparator
can't parse, or a stored range bound it can't evaluate. `Check` separates those
as `VerdictUnknown`. `Snapshot()` reports each shard's cursor and when the
snapshot was last swapped in, so a caller can refuse verdicts older than its
freshness budget.

`Open` starts a background goroutine that re-fetches the bundle every
`RefreshInterval` and atomically swaps the snapshot; readers never block. The
`BundleSource` is the swappable distribution piece — `FileBundleSource` reads a
local file today; the recommended path is to download the bundle out-of-band (a
CI job, sidecar, or init container) and point the file source at it.

## Build & ship

The `cmd/fastvuln` worker and the `build-full` / `build-delta` GitHub Actions
build the per-shard bundle and publish it as the `fastvuln-bundle` artifact
(`bundle.tar.gz`). See the top-level README's "Run your own worker", and
[`deployment.md`](deployment.md) for the orc + snapshot-store + pods layout.

## Internals

- **Mechanics** (data structure, lookup path, refresh, LSM compaction):
  [`how-it-works.md`](how-it-works.md).
- **Why it's shaped this way** (FST over the alternatives, pkg-keys-with-range-blob,
  OSV as source of truth, shard-local FSTs): [`why.md`](why.md) and the
  [ADRs](adr/).
- **Numbers** (per-shard footprints across all 44 OSV ecosystems):
  [`benchmarks.md`](benchmarks.md).

## How we know it works

`make validate` builds the FST from the real OSV dump and asserts, against
ground truth derived from the records, that **every** explicitly-enumerated
affected version returns `IsKnownVulnerable=true` (exact recall) and that random
non-advisory queries never do (no false positives) — plus determinism. See the
top-level README's "How we know it works".
