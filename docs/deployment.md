# Deployment

How the FST engine reaches production: who builds snapshots, where they live,
how pods consume them. For *why* this shape was chosen see
[ADR-0008](adr/0008-gha-artifact-distribution.md) and
[ADR-0009](adr/0009-full-plus-deltas.md).

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│   ORC (build process)                       SNAPSHOT STORE (pluggable)  │
│   - pulls OSV zip + modified_id.csv         - manifest.json (index)     │
│   - builds FST + packed ranges per shard    - full/<sha256>.vdb         │
│   - publishes full + deltas                 - deltas/<from>-<to>.dlt    │
│   - runs as GH Action OR any container      - GH Releases / S3 / HTTP   │
└─────────────────────────────────────────────────────────────────────────┘
                                          ▲                    │
                                          │ HTTP (conditional) │
                                          │                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│   POD (fastvuln library consumer)                                       │
│   - cold start: GET manifest → GET fulls → mmap                         │
│   - steady state: poll manifest, apply deltas, atomic swap              │
│   - pod restart: replays the cold-start path                            │
└─────────────────────────────────────────────────────────────────────────┘
```

## Orc (the builder)

A small Go binary at `cmd/fastvuln-orc/`. Runs either as a scheduled GitHub
Actions workflow or as any container/cron pointed at a `SnapshotStore`.

```
every 5 min (delta tick):
  for each shard:
    HEAD osv-vulnerabilities/<shard>/modified_id.csv with If-None-Match
    if 304: continue
    diff modified-since-local-cursor → changed_ids
    GET each changed advisory (parallel, conditional)
    serialise as delta record: {add: [...], tombstone: [...], cursor: now}
    PUT to store/deltas/<shard>-<seq>.dlt
    update manifest.json

every 24 h (full tick), or when N deltas accumulated:
  for each shard:
    rebuild full FST + packed ranges from current base
    PUT store/full/<shard>-<sha256>.vdb
    prune old deltas + previous-previous full
    update manifest.json
```

### Tunables

| Knob | Default | Why |
|---|---|---|
| Delta tick | 5 min | GH Actions cron min resolution; OSV updates near-real-time. |
| Full tick | 24 h | Bounds delta-chain length; balances bandwidth vs rebuild cost. |
| Force full when delta_log_size > | 5% of base | Long chains hurt cold start. |
| Concurrent shard workers | `min(N, 8)` | Saturates network without thrashing. |

### What the orc does *not* do

- Does not evaluate vulns. Builds the index, that's it.
- Does not push to pods. Pods pull on their own cadence.
- Does not keep state between runs other than the snapshot store — ephemeral
  by design, so a GH Actions runner is sufficient.

## Snapshot store — the wire format

### Manifest

```json
{
  "version": 1,
  "generated_at": "2026-05-28T05:00:00Z",
  "orc_version": "v0.4.0",
  "shards": {
    "npm": {
      "full": {
        "url": "full/npm-7e3a4f9c...vdb",
        "sha256": "7e3a4f9c...",
        "size_bytes": 5242880,
        "advisory_count": 219720,
        "cursor": "2026-05-28T04:30:00Z"
      },
      "deltas": [
        {
          "url": "deltas/npm-04500-04550.dlt",
          "from_cursor": "2026-05-28T04:50:00Z",
          "to_cursor":   "2026-05-28T04:55:00Z",
          "sha256": "...",
          "size_bytes": 12450,
          "op_count": 47
        }
      ]
    }
  }
}
```

### Full snapshot file

mmap-friendly bundle (FST + ranges + dictionaries), CRC32C trailer, sha256 in
the manifest. Layout described in
[`how-it-works.md` §2](how-it-works.md#2-the-data-structure-per-shard).

### Delta file

```
[HEADER 32B]   magic "FVDT" | version | from_cursor | to_cursor
[OPS BLOB]     length-prefixed records:
                 type:u8  (add=1, tombstone=2)
                 advisory_id_len:varint
                 advisory_id
                 payload (for add: packed range record; for tomb: empty)
[TRAILER 8B]   CRC32C of header+ops
```

Append-only within a chain; applying them is associative, so clients can
fetch a contiguous run in any order and replay in cursor order.

## Pod consumption protocol

### Cold start

```
1. GET <store>/manifest.json
2. for shard in cfg.shards:
     if local_full_digest matches manifest.shards[shard].full.sha256:
         mmap local file
     else:
         GET store/full/<...>.vdb → save to disk, verify sha256, mmap
3. apply manifest.shards[shard].deltas in cursor order
4. install via atomic.Pointer.Store (RCU swap)
5. start refresh goroutine
```

Cold-start budget:

- Bundle size for npm shard alone (range-aware, 100% coverage): **6.19 MB
  serialized**.
- All-44-ecosystem aggregate in `fst_ranges` mode is not yet measured —
  target < 100 MB, see [`benchmarks.md`](benchmarks.md). The closest existing
  number (3.26 MB for the pkg-name-only FST across all shards) is a lower
  bound, not the headline.
- Download over a CDN, per-shard bundle: typically < 1 s.
- mmap + CRC verify: < 50 ms per shard.
- Delta apply (typical 50 ops): < 50 ms.

End-to-end cold start: a few seconds wall-clock; sub-second for a small
subset like `npm,PyPI,Maven,Go`.

### Steady-state refresh

```
every cfg.refresh_interval (default 60s):
  GET store/manifest.json with If-None-Match → 304 if unchanged
  if changed:
    - new full available? download, mmap, swap, prune old deltas
    - new deltas?       download, apply over current, swap
```

The pod **never** re-downloads a full just because deltas piled up — only
when the orc rotated to a new full. Steady-state bandwidth: ~5–10 MB/day/pod.

### Failure modes

| Failure | Pod behavior |
|---|---|
| Manifest 5xx / timeout | Keep current snapshot. Exponential backoff. |
| File 4xx / 404 | Log + alarm; keep current snapshot. |
| sha256 mismatch | Reject, do not swap. |
| Delta apply error | Roll back delta layer, fall back to base, trigger fresh full pull. |
| Store goes away forever | Pod runs on last-known-good. Optional mirror list. |

The library never fails-open — a stale snapshot is preferred over no snapshot.

## Storage backends

`store.SnapshotStore` interface (proposed) with these implementations:

| Backend | Use case | Notes |
|---|---|---|
| `GitHubReleasesStore` | OSS default | One rolling release; CDN-backed; unauthenticated for public repos. |
| `HTTPStore` | Self-hosted static files | Any URL serving manifest + files. |
| `S3Store` | Cloud-native | Already partially built. |
| `GCSStore` | Cloud-native | Symmetric with S3. |
| `LocalDirStore` | Dev / tests | Already exists. |

GH Actions artifacts are useful **inside CI** (debugging an orc run) but are
ephemeral, auth-gated, and not CDN-cached — see
[ADR-0008](adr/0008-gha-artifact-distribution.md) for the comparison.

## Cost envelope

All numbers below are measured `fst_ranges` (range-aware engine, 100%
coverage).

| Actor | Bandwidth | RAM | CPU |
|---|---|---|---|
| Orc, full rebuild of npm (every 24h) | ~340 MB raw OSV zip + 6.19 MB bundle push | ~50 MB peak | ~14 s wall |
| Orc, delta tick (every 5 min) | ~10 KB modified_id.csv + ~50 advisories | < 5 MB | < 1 s |
| Pod cold start, `npm` only | 6.19 MB bundle | 8.45 MB heap | < 1 s wall |
| Pod cold start, `PyPI` only | 6.53 MB bundle | 9.03 MB heap | < 1 s wall |
| Pod cold start, `Go` only | 0.21 MB bundle | 0.57 MB heap | < 1 s wall |
| Pod cold start, **npm + PyPI + Go** | **12.93 MB bundle** | **17.55 MB heap** | a few seconds |
| Pod cold start, all 18 **language** ecosystems | 25.8 MB bundle | **43.6 MB heap** | a few seconds |
| Pod cold start, all 44 OSV ecosystems (incl. distros) | 731.9 MB bundle | 1,253.9 MB heap | tens of seconds |
| Pod steady state | ~5–10 MB / day | flat | negligible |

Distro feeds (Ubuntu / Debian / Alpine / RHEL / SUSE / …) account for
**97% of the all-44 cost** — Ubuntu alone is 1.025 GB heap. Most
application-scanning workloads don't need them; see
[`benchmarks.md`](benchmarks.md) for the breakdown.
