# fastvuln — the FST engine

> fastvuln's engine answers the version-precise question
> **`Check(ecosystem, package, version)`** deterministically — zero
> false positives, zero false negatives within the snapshot cursor — from a
> per-shard index that maps a package name to its packed list of vulnerable
> version ranges. Why an exact index and not a bloom filter or another compact
> probabilistic structure is recorded in [ADR-0001](adr/0001-fst-engine.md);
> the index is a MARISA trie ([ADR-0023](adr/0023-marisa-package-index.md)).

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

    "github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

engine, err := vulndb.Open(ctx, vulndb.Config{
    Ecosystems:      []string{"npm"},
    RefreshInterval: 5 * time.Minute,
}, &vulndb.FileSource{Path: "/var/cache/fastvuln/bundle.tar.gz"})
if err != nil {
    panic(err)
}
defer engine.Close()

switch engine.Check("npm", "lodash", "4.17.20") {
case vulndb.VerdictVulnerable:
    // block
case vulndb.VerdictNotVulnerable:
    // allow
case vulndb.VerdictUnknown:
    // the engine can't answer — fail closed or fall back to another source
}
```

**Treat `VerdictUnknown` as "can't tell", never as clean.** It covers no
snapshot loaded, ecosystem not loaded, a version string the ecosystem's
comparator can't parse, and a stored range bound it can't evaluate.
`Lookup` returns the same verdict plus every advisory covering the version,
with its kind (vulnerability or malware), severity and aliases. `Snapshot()` reports each shard's cursor and when the
snapshot was last swapped in, so a caller can refuse verdicts older than its
freshness budget.

`Open` starts a background goroutine that re-fetches the bundle every
`RefreshInterval` and atomically swaps the snapshot; readers never block. The
`Source` is the swappable distribution piece: `FileSource` reads a local
file, and `stream.Source` follows a published bundle stream (GHCR or S3, see
[deployment.md](deployment.md)) with one conditional request per refresh. A
CLI or an install hook wants the local database instead: `fastvuln.DB`
(`Sync`, `Check`) or `vulndb.OpenDir`, memory-mapped.

The engine itself lives in `internal/fst`; `vulndb` is its public surface.

## Build & ship

The `cmd/fastvuln-build` worker and the `build-full` / `build-delta` GitHub Actions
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

`mise run validate` builds the FST from the real OSV dump and asserts, against
ground truth derived from the records, that **every** explicitly-enumerated
affected version returns `IsKnownVulnerable=true` (exact recall) and that random
non-advisory queries never do (no false positives) — plus determinism. See the
top-level README's "How we know it works".
