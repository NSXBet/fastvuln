# How it works

Mechanics of the engine that answers `IsKnownVulnerable(shard, pkg, version)`.
For *why* it's built this way (and why not a bloom or other compact filter), see
[`why.md`](why.md) and the [ADRs](adr/). For numbers, see
[`benchmarks.md`](benchmarks.md).

## 1. The question being answered

```
IsKnownVulnerable(shard, package, version) bool
```

- `shard` — an OSV ecosystem (`npm`, `PyPI`, `Maven`, …).
- `package` — package name as OSV uses it.
- `version` — the exact version the caller is about to install.

Deterministic: no false positives, no false negatives within the snapshot's
cursor. The answer is a function of (snapshot, query).

The cursor is kept per shard and is the newest OSV `modified` timestamp the
index reflects — taken from the records themselves at build-full time, never
from the wall clock, so nothing OSV changed while the dump was being exported
falls between the dump and the first delta. A delta that fails to fetch or
parse any advisory publishes nothing, so the cursor never moves past an
advisory that wasn't applied.

## 2. The data structure (per shard)

Each shard is one mmap-able bundle:

```
┌─────────────────────────────────────────────────────────────────┐
│  manifest.json   small header: cursor, sizes, checksums         │
│  fst.bin         MARISA trie: pkg_name → key ID                 │
│                  + row ends by key ID into ranges.bin           │
│  ranges.bin      per-pkg list of vulnerable ranges              │
│  versions.dict   front-coded unique version strings             │
│  advisories.dict front-coded advisory IDs                       │
└─────────────────────────────────────────────────────────────────┘
```

Each range carries: kind (symbolic interval / enumerated point), boundary IDs
into `versions.dict`, and the advisory ID into `advisories.dict`.

## 3. Lookup path

```go
rowid, ok := fst.Get(pkg)        // O(|pkg|), ~20 ns
if !ok { return false }          // pkg has no advisories — done
off, n := unpack(rowid)
ranges := decode(ranges.bin[off:off+n])
for r := range ranges {
    if compareSemver(version, r) { return true }
}
return false
```

End-to-end: sub-µs per query. No I/O. No locks on the hot path.

## 4. How a snapshot gets built

Two workflows, both publishing to the same bundle stream (an OCI registry,
an S3 prefix, or a GitHub Actions artifact when neither is configured;
ADR-0011):

| Workflow | Cadence | Input | Output |
|---|---|---|---|
| `build-full` | daily + manual | OSV `all.zip` | full rebuild |
| `build-delta` | every 10 min | OSV `modified_id.csv` rows strictly after each shard's cursor | delta applied to base + republish |

Both extract `affected[].ranges[].events[]` (symbolic) **and**
`affected[].versions[]` (enumerated points) into the per-pkg range blob — so
all OSV advisories are covered, not just those with enumerated versions.

A stream stores each file of the bundle as its own compressed blob, named by
its hash, behind a pointer that lists them
([ADR-0016](adr/0016-incremental-compressed-sync.md)). A delta rewrites only
`manifest.json` and the `secondary.bin` of the shards it touched, so a publish
after a delta uploads those, and `fastvuln sync` downloads those and reuses
the rest from the database it replaces.

## 5. How a consumer loads a snapshot

`vulndb.Open` is the entry point for a long-running process. It takes a
`Source` (a file, or a bundle stream on GHCR or S3) and produces a
ready-to-query `*Engine`; `vulndb.OpenDir` maps a bundle directory the local
database installed instead. Code path:
[`internal/fst/engine.go`](../internal/fst/engine.go), behind
[`vulndb`](../vulndb/vulndb.go).

```go
engine, _ := vulndb.Open(ctx, vulndb.Config{
    Ecosystems:      []string{"npm"},
    RefreshInterval: 5 * time.Minute,
}, &vulndb.FileSource{Path: "/var/cache/fastvuln/bundle.tar"})
defer engine.Close()
verdict := engine.Check("npm", "lodash", "4.17.20")
```

Under the hood (`engine.go:62-83`):

1. `Fetch` the tarball via the `BundleSource`.
2. `UnpackBundle` → manifest + per-shard `fst.bin`, `ranges.bin`,
   `versions.dict`, `advisories.dict`, optional secondary delta layer.
3. `marisa.Load` each shard's trie (checked, then used in place) and its
   row-end table.
4. Verify the manifest references the shards the caller asked for.
5. Install via `atomic.Pointer[engineState].Store`. Readers never block; the
   old snapshot is GC'd once no goroutine still references it.
6. Spawn the **refresh goroutine** (see §6.1).

## 6. Refresh (auto-update on the consumer side)

### 6.1 The scheduler

A single goroutine, started by `Open`, ticks on `Config.RefreshInterval`
(default **5 minutes**) and calls `loadOnce` again — same path as the cold
load. Implementation:
[`internal/fst/engine.go:272-286`](../internal/fst/engine.go#L272-L286).

```
for {
  select {
  case <-ctx.Done():      return
  case <-ticker.C:        loadOnce(ctx)   // re-fetch + atomic swap
  }
}
```

On error, the previous snapshot stays live; the loop logs and tries again next
tick. `Engine.Close` cancels the context and waits for the goroutine to drain
(`refreshDone` channel).

### 6.2 What the goroutine actually does at each tick

Re-fetches the **entire bundle** through the `BundleSource` and re-installs.
The `BundleSource` is the swappable piece — for a file source this is cheap
(local read); for an HTTP/GH-Releases source the source should honor
`If-None-Match`/`ETag` to skip the body when nothing changed.

The engine itself does *not* poll OSV. It only consumes pre-built bundles.
Building those bundles (and producing deltas) is the orc's job — see
[`deployment.md`](deployment.md).

## 7. Incremental refresh on the build side (LSM)



The package index (a MARISA trie) is immutable, so writes can't mutate the
base. The build-side
layering is LSM-style:

```
query → secondary (mutable, dirty pkgs since last compaction)
      → base FST (immutable, mmap'd)
```

The secondary holds the full range list for any pkg that changed since the
last full rebuild. On compaction (default: ≥ 2 000 dirty pkgs) a new base FST
is built and the secondary is drained.

Tombstones: an advisory named in a delta with no ranges (withdrawn, or no
longer affecting the shard) is removed from every pkg it covered; a pkg left
with no ranges keeps an empty secondary row that masks the base (ADR-0004).

## 8. Repo layout

```
packages/fastvuln/       Go module (ADR-0015)
  (root)                 SDK facade: local database sync, batch check, the report
  vulndb/                public engine surface (Check, Lookup, Open, OpenDir)
  localdb/               the on-disk database (ADR-0013)
  lockfile/              lockfiles as queries (osv-scalibr extractors)
  stream/                bundle streams; stream/oci (GHCR), stream/s3, stream/streamtest
  internal/fst/          FST engine (builder, bundle, engine, ranges, delta, version)
  cmd/fastvuln-build/    pipeline: build-full, apply-delta, drift, publish, fetch, verified
  examples/embed/        a third-party CLI with fastvuln built in
  bench/                 benchmarks (ramcompare, lsmsecondary) + validation harness
packages/client/         fastvuln-client: typed TypeScript client for the CLI
packages/bun-scanner/    Bun install scanner
apps/cli/                Go module: the fastvuln CLI (sync, check, scan)
```
