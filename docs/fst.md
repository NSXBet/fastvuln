# fastvuln — FST Engine (range-aware)

> One of fastvuln's two engines. The FST answers the version-precise question
> **`IsKnownVulnerable(shard, package, version)`** deterministically — zero
> false positives, zero false negatives within the snapshot cursor — from a
> per-shard [vellum](https://github.com/blevesearch/vellum) FST that maps a
> package name to its packed list of vulnerable version ranges. For the
> cheaper name-only question (*has this name ever been in an advisory?*), see
> the [bloom engine](bloom.md). The two are co-equal options — pick by the
> question you're asking ([ADR-0001](adr/0001-two-engines.md)).

**When to reach for the FST:** you need a trustworthy yes/no for a *specific
version* — gating an install, a CI check, an admission controller — with no
second lookup. It indexes both OSV `affected[].ranges[].events[]` (symbolic
intervals) and `affected[].versions[]` (enumerated points), so it covers 100%
of advisories, including the ~92% that describe ranges rather than enumerating
versions. The price is ~15× the RAM of the bloom (~8.5 MB heap for npm).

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

vulnerable := engine.IsKnownVulnerable("npm", "lodash", "4.17.20")
```

`Open` starts a background goroutine that re-fetches the bundle every
`RefreshInterval` and atomically swaps the snapshot; readers never block. The
`BundleSource` is the swappable distribution piece — `FileBundleSource` reads a
local file today; the recommended path is to download the bundle out-of-band (a
CI job, sidecar, or init container) and point the file source at it.

## Build & ship

The `cmd/fastvuln-fst` worker and the `build-fst-full` / `build-fst-delta`
GitHub Actions build the per-shard bundle and publish it as the
`fastvuln-fst-bundle` artifact (`bundle.tar.gz`). See the top-level README's
"Run your own worker", and [`deployment.md`](deployment.md) for the orc +
snapshot-store + pods layout.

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
