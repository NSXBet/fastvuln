# How it works

Mechanics only. For *why* it's built this way, see [`why.md`](why.md) and the
[ADRs](adr/). For numbers, see [`benchmarks.md`](benchmarks.md).

## 1. The question being answered

```
IsKnownVulnerable(shard, package, version) bool
```

- `shard` — an OSV ecosystem (`npm`, `PyPI`, `Maven`, …).
- `package` — package name as OSV uses it.
- `version` — the exact version the caller is about to install.

Deterministic: no false positives, no false negatives within the snapshot's
cursor. The answer is a function of (snapshot, query).

## 2. The data structure (per shard)

Each shard is one mmap-able bundle:

```
┌─────────────────────────────────────────────────────────────────┐
│  manifest.json   small header: cursor, sizes, checksums         │
│  fst.bin         vellum FST: pkg_name → uint64                  │
│                  value = (offset:40 | len:24) into ranges.bin   │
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

Two workflows, both publishing to the same GitHub Actions artifact
`fastvuln-fst-bundle`:

| Workflow | Cadence | Input | Output |
|---|---|---|---|
| `build-fst-full` | weekly + manual | OSV `all.zip` | full rebuild |
| `build-fst-delta` | hourly | OSV `modified_id.csv` since last cursor | delta applied to base + republish |

Both extract `affected[].ranges[].events[]` (symbolic) **and**
`affected[].versions[]` (enumerated points) into the per-pkg range blob — so
all OSV advisories are covered, not just those with enumerated versions.

## 5. How a consumer loads a snapshot

```go
engine, _ := fst.OpenFromGitHubArtifact(ctx, fst.Config{
    Repo:   "NSXBet/fastvuln",
    Token:  os.Getenv("GITHUB_TOKEN"),
    Shards: []string{"npm"},
})
defer engine.Close()
ok := engine.IsKnownVulnerable("npm", "lodash", "4.17.20")
```

Under the hood:

1. Download the artifact tarball (a few MB; ~3 MB for **all** OSV ecosystems
   combined).
2. mmap each shard's `fst.bin` + `ranges.bin`.
3. Verify checksums against `manifest.json`.
4. Install via atomic pointer swap. Readers never block.
5. Background goroutine re-checks the manifest on a configurable interval and
   hot-swaps newer snapshots.

## 6. Incremental refresh (LSM)

Vellum FSTs are immutable, so writes can't mutate the base. The runtime layers:

```
query → secondary (mutable, dirty pkgs since last compaction)
      → base FST (immutable, mmap'd)
```

The secondary holds the full range list for any pkg that changed since the
last full rebuild. On compaction (default: ≥ 2 000 dirty pkgs) a new base FST
is built and the secondary is drained.

Tombstones are ignored in the POC; the weekly full rebuild handles state
drift.

## 7. Repo layout

```
internal/fst/        FST engine (builder, bundle, engine, ranges, delta, version)
cmd/fastvuln-fst/    CLI driver
examples/fst-consumer/  minimal library consumer
bench/               benchmarks + auto-generated outputs (RAMCOMPARE*.md)
filter/              legacy bloom engine (preserved, see docs/legacy-bloom.md)
```
