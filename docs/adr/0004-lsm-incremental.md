# ADR-0004: LSM-style incremental refresh

**Status:** Accepted

## Context

Vellum FSTs are **immutable** — any mutation is a full rebuild (~150–250 ms
for 216k npm keys, plus the OSV-zip parse cost). New CVEs land continuously;
we want sub-minute freshness without paying a full rebuild per tick.

OSV publishes per-shard `modified_id.csv` (kB scale), so we know exact deltas
since any cursor.

The workload is read-mostly, write-rare — classic Lucene / Bleve / Tantivy
shape.

## Decision

LSM-style layering:

```
query → secondary (mutable, dirty pkgs since last compaction)
      → base FST (immutable, mmap'd)
```

- **Base**: immutable vellum FST + ranges blob. Rebuilt by the weekly full
  workflow.
- **Secondary**: in-memory mutable structure, holds the full range list for
  any pkg that changed since the last compaction. A present row is
  authoritative and masks the base.
- **Unit of change is the advisory.** A delta names the advisories that
  changed and carries their current ranges. For each named advisory its old
  ranges are dropped from every pkg that held them and its new ranges added;
  every other advisory's ranges on those pkgs are kept. (Replacing the whole
  pkg list with only the delta's ranges — the original POC behaviour — erased
  every other advisory of a pkg the moment one of them changed: a false
  negative.) The operation is idempotent, so replaying an overlapping window
  of the modified feed is safe.
- **Compaction trigger**: ≥ 2 000 dirty pkgs (≈ 1% of npm pkg count).
- **Tombstones**: an advisory named with no ranges (withdrawn, or no longer
  affecting the shard) is removed from every pkg it covered; a pkg left with
  no ranges keeps an empty secondary row that masks the base.

### Secondary structure: `map[string]struct{}`

Bench at operating threshold N=10 000 (full numbers in
[`benchmarks.md`](../benchmarks.md#secondary-structure-lsm-mutable-layer)):

| Mode | HeapAlloc | Lookup-hit | Insert |
|---|---|---|---|
| **`map`** | **0.82 MB** | **11.5 ns** | **22 ns** |
| `sorted_slice` | 0.55 MB | 110 ns | 470 ns |
| `skiplist_diy` | 1.81 MB | 214 ns | 219 ns |

Every query pays the secondary lookup; the 0.26 MB RAM premium over
`sorted_slice` is irrelevant against the multi-MB per-shard FST baseline. No
external dep meets the 1.3× threshold to displace the stdlib winner.

## Alternatives considered

- **Full rebuild every tick**: ~250 ms per shard, prohibitive at sub-minute
  cadence × 44 shards.
- **Mutable FST (no immutable base)**: would need an alternative library
  (e.g., dynafed); we lose vellum's mmap-friendliness and ecosystem maturity.
- **Append-only delta log without compaction**: read-side cost grows
  unboundedly; eventually defeats the FST's O(|pkg|) lookup.

## Cost envelope

| Metric | Value |
|---|---|
| Lookup during refresh | 2 probes (secondary + base) ≈ sub-µs |
| RAM peak during compaction | 2× base ≈ 10 MB |
| Full vellum rebuild (216k keys) | 150–250 ms |
| Bandwidth per refresh | ~110 KB |
| Bytes/CVE amortized | ~60 B |

## Consequences

- Two refresh paths (incremental + scheduled full) live in the orc.
- Pods see at most a small `O(dirty_pkgs)` secondary in front of the base FST
  until the next compaction lands.
- Atomic pointer swap (RCU) is the only synchronization between hot path and
  refresh — readers never block on a snapshot swap.
