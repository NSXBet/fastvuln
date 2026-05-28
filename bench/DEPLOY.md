# Production deployment — orchestrator, snapshot store, refresh

Proposal companion to [`bench/DESIGN.md`](DESIGN.md). Discusses **how** the
FST + packed-range engine reaches production: who builds the snapshots, where
they live, how pods consume them, and how the system stays open-source
friendly with pluggable storage.

> Status: **proposal**. Numbers cited from `bench/RAMCOMPARE.md` and
> `bench/RAMCOMPARE-ALL.md`. Implementation plan in §7.

---

## TL;DR

```
┌─────────────────────────────────────────────────────────────────────────┐
│   ORC (build process)                       SNAPSHOT STORE (pluggable)  │
│   ─ pulls OSV zip + modified_id.csv         ─ manifest.json (index)     │
│   ─ builds FST + packed ranges per shard    ─ full/<sha256>.vdb         │
│   ─ publishes full + deltas                 ─ deltas/<from>-<to>.dlt    │
│   ─ runs as GH Action OR any container      ─ GH Releases / S3 / HTTP   │
└─────────────────────────────────────────────────────────────────────────┘
                                          ▲                    │
                                          │ HTTP (conditional) │
                                          │                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│   POD (fastvuln library consumer)                                       │
│   ─ cold start: GET manifest → GET fulls → mmap                         │
│   ─ steady state: poll manifest, apply deltas, atomic swap              │
│   ─ pod restart: replays the cold-start path                            │
└─────────────────────────────────────────────────────────────────────────┘
```

Two key decisions defended below:

1. **Full + deltas, both published.** Pods get cheap cold start (one full) and
   cheap steady state (deltas).
2. **Storage is pluggable.** Default = GitHub Releases (zero setup, public
   CDN). Adapters for S3, GCS, R2, generic HTTP, local dir.

---

## 1. Why split orc from pod

Today the pod itself fetches OSV and builds its filter at startup, paying ~10
seconds of build time and burning bandwidth that scales with the number of
pods. Splitting changes that:

- **Build cost paid once** (in the orc) instead of N times (once per pod).
- **Pods become read-only consumers** — simpler, faster startup, fewer egress
  egress to GCS/OSV.
- **Build provenance is auditable**: a single CI workflow produces every
  snapshot, signed and content-addressed.

The pod's `OSVHTTPSource` stays in the library as a fallback for users who
don't want to operate an orc — but the recommended path is "consume the
snapshot store".

---

## 2. Orc — what it does

A small Go binary at `cmd/fastvuln-orc/` (proposed). Runs as:

- A scheduled **GitHub Actions workflow** in a public repo (the default,
  zero-cost for OSS), or
- Any container/cron job pointed at any `SnapshotStore` backend.

### 2.1 Loop

```
every 5 min (delta tick):
  for each shard in cfg.shards:
    HEAD osv-vulnerabilities/<shard>/modified_id.csv with If-None-Match
    if 304:           continue                                    # 0 bytes
    diff modified-since-local-cursor → changed_ids
    GET each changed advisory (parallel, conditional)
    apply diff to in-memory base FST + ranges
    serialise as a delta record: {add: […], tombstone: […], cursor: now}
    PUT to store/deltas/<shard>-<seq>.dlt
    update manifest.json under store/

every 24 h (full tick) — or N deltas accumulated since last full:
  for each shard:
    rebuild full FST + packed ranges from current base
    PUT store/full/<shard>-<sha256>.vdb
    prune deltas whose `to` ≤ new full cursor
    prune previous-previous full (keep last-2 for rollback)
    update manifest.json
```

### 2.2 Tunables

| Knob | Default | Why |
|---|---|---|
| Delta tick | 5 min | GH Actions cron min resolution; OSV publishes near-real-time |
| Full tick | 24 h | Bounds delta chain length; balances bandwidth vs rebuild cost |
| Force full when delta_log_size > | 5 % of base | Long chains hurt cold start |
| Concurrent shard workers | `min(N, 8)` | Saturates network without thrashing |

### 2.3 What the orc does *not* do
- Does **not** evaluate vulns. It builds the index, that's it.
- Does **not** push to pods. Pods pull on their own cadence.
- Does **not** keep state between runs other than the snapshot store —
  ephemeral by design, so a GH Action runner is sufficient.

---

## 3. Snapshot store — the wire format

### 3.1 Manifest (`manifest.json`)

Single small file. Always fetched first; tiny (~few KB).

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
    },
    "PyPI": { ... },
    ...
  }
}
```

### 3.2 Full snapshot file (`<shard>-<sha256>.vdb`)

Layout from `bench/DESIGN.md §3.3`, plus a manifest section that records the
build cursor. mmap-friendly, CRC32C trailer.

### 3.3 Delta file (`<shard>-<from>-<to>.dlt`)

```
[HEADER 32B]   magic "FVDT" | version | from_cursor | to_cursor
[OPS BLOB]     length-prefixed records:
                 type:u8  (add=1, tombstone=2)
                 advisory_id_len:varint
                 advisory_id
                 payload (for add: packed range record; for tomb: empty)
[TRAILER 8B]   CRC32C of header+ops
```

Deltas are **append-only** within a chain; applying them is associative so
clients can fetch a contiguous run in any order and replay in cursor order.

### 3.4 Verification

- Every file's `sha256` is in the manifest.
- Manifest itself is small enough to fetch every poll; a future enhancement
  signs it with Sigstore so a tampered store can't lie about hashes.

---

## 4. Pod consumption protocol

### 4.1 Cold start (`fastvuln.Open(ctx, cfg)`)

```
1. GET <store>/manifest.json
2. for shard in cfg.shards:
     if local_full_digest matches manifest.shards[shard].full.sha256:
         mmap local file (already on disk from a previous pod)
     else:
         GET store/full/<…>.vdb → save to disk, verify sha256, mmap
3. apply manifest.shards[shard].deltas in cursor order
4. install snapshot via atomic.Pointer.Store (RCU swap as in filter/filter.go)
5. start refresh goroutine
```

Cold-start budget (measured ground truth from `bench/RAMCOMPARE-ALL.md`):

- Full snapshot serialized size, **every OSV ecosystem combined: 3.26 MB**
  (npm alone is 2.46 MB — the long tail of 43 other shards adds ~0.8 MB total).
- Download over a CDN: < 1 s.
- mmap + CRC verify: < 50 ms per shard, so < 2.2 s worst case for 44 shards.
- Delta apply (typical 50 ops): < 50 ms.

End-to-end cold start: **~2-3 s wall** for a pod that wants every OSV
ecosystem. A pod scoped to just `npm,PyPI,Maven,Go` is sub-second.

### 4.2 Steady-state refresh

```
every cfg.refresh_interval (default 60s):
  GET store/manifest.json with If-None-Match  →  304 if unchanged (no body)
  if changed:
    diff manifest vs local snapshot:
      - new full available? download, mmap, swap, prune old deltas
      - new deltas? download, apply over current snapshot, swap
```

The pod **never** re-downloads a full just because deltas piled up — only when
the orc has actually rotated to a new full. That keeps steady-state bandwidth
flat at ~5-10 MB/day per pod.

### 4.3 Pod restart

Identical to cold start, but:
- If the previous pod left full files on a persistent volume, mmap them and
  only apply incremental deltas since their cursor. Restart cost: <500 ms.
- If no local files (fresh pod, ephemeral disk): full download, same as 4.1.

### 4.4 Failure modes

| Failure | Pod behavior |
|---|---|
| Manifest 5xx / timeout | Keep current snapshot live. Exponential backoff. |
| File 4xx / 404 | Log + alarm; keep current snapshot. |
| sha256 mismatch | Reject, do not swap. |
| Delta apply error | Roll back delta layer, fall back to base. Trigger fresh full pull. |
| Store goes away forever | Pod runs on last-known-good. Optional: configure mirror list. |

The library never fails-open — a stale snapshot is preferred over no snapshot.
Today's `filter/failclosed.go` policy applies unchanged.

---

## 5. Storage backends — keeping it open source

`store.Store` interface already exists in this repo (`store/store.go:37`,
already extended to S3 by `store/s3.go`). We extend it with:

```go
type SnapshotStore interface {
    // Existing surface for the filter snapshot.
    Load(ctx) (*filter.Filter, error)
    Save(ctx, *filter.Filter) error

    // New surface for the deploy flow.
    LoadManifest(ctx) (Manifest, error)
    PutManifest(ctx, Manifest) error
    PutShardFull(ctx, shard string, body []byte) (sha256 string, err error)
    PutShardDelta(ctx, shard string, body []byte) (sha256 string, err error)
    GetShardFull(ctx, shard, sha256 string) ([]byte, error)
    GetShardDelta(ctx, shard, sha256 string) ([]byte, error)
    PruneShard(ctx, shard string, keepFulls int, keepDeltasSince time.Time) error
}
```

### Implementations

| Backend | Use case | Notes |
|---|---|---|
| **`GitHubReleasesStore`** | Open-source default | One rolling release `current`; files uploaded with `--clobber`. Pulls work unauthenticated for public repos. |
| `HTTPStore` | Self-hosted static files | Reads from any URL serving the manifest + files. Write side optional (signed PUT URLs). |
| `S3Store` | Cloud-native | Already partially built. Add the new surface on top. |
| `GCSStore` | Cloud-native | Symmetric with S3. |
| `LocalDirStore` | Dev / tests | Already exists. Extend for the new surface. |

### Why GitHub Releases as the default

- **Free for public repos**, no infra to maintain.
- **CDN-backed** (GitHub's CDN serves release assets globally).
- **Public access** — pods need no auth to pull.
- **Versioned** — git tag = snapshot version, full history retained.
- **Discoverable** — `gh release view current` shows what's published.

Drawbacks: GH Releases doesn't support arbitrary HTTP `If-None-Match` on
assets (returns 200 always). Workaround: pods compare the manifest's
`generated_at` field instead of relying on ETag headers. Tiny manifest (~5 KB),
so the cost of always downloading it is negligible.

### Why **not** GH Actions artifacts as the distribution mechanism

GH Actions artifacts are:
- **Ephemeral** (90-day default retention).
- Tied to a workflow run ID, not a stable URL.
- Require GH auth to download.
- Not CDN-cached.

They are useful **inside CI** (debugging an orc run) but not as the public
distribution path. The bench's existing `.github/workflows/ram-compare.yml`
uses artifacts in the appropriate role: capturing the report from each run.

---

## 6. GH Actions workflow for the orc

`.github/workflows/orc.yml` (proposed):

```yaml
name: orc

on:
  workflow_dispatch:
  schedule:
    - cron: "*/5 * * * *"  # GH cron has 5-15 min jitter in practice

permissions:
  contents: write   # to push to GH Releases

concurrency:
  group: orc
  cancel-in-progress: false   # let an in-flight build finish

jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v4
      - uses: jdx/mise-action@v2

      - name: Cache OSV mirror
        uses: actions/cache@v4
        with:
          path: .cache/osv
          key: osv-mirror-${{ github.run_id }}
          restore-keys: osv-mirror-

      - run: make orc-tick STORE=github-releases REPO=${{ github.repository }}
```

The `make orc-tick` target invokes `cmd/fastvuln-orc` configured for the
GitHub-Releases backend. Same binary works pointed at S3 or any HTTP target.

---

## 7. Implementation plan

Phased so each step is independently shippable.

### Phase 1 — Snapshot format
- Define on-disk layout for full `.vdb` (FST + packed ranges) and `.dlt` (delta records).
- Extend `filter/snapshot.go` with the new magic/version, keeping backwards-read for the old bloom format.
- CRC32C trailer, sha256 in manifest.

### Phase 2 — Orc skeleton (full-only)
- `cmd/fastvuln-orc build` — one-shot: pull OSV, build per shard, publish via `LocalDirStore`.
- Verified by a smoke test in `e2e/orc_test.go`.

### Phase 3 — `GitHubReleasesStore`
- Implement against `gh` CLI or the GH REST API.
- Publish manifest + fulls to a public test repo.
- Wire `.github/workflows/orc.yml`.

### Phase 4 — Pod consumer
- New source `fastvuln.SnapshotStoreSource` that pulls manifest + fulls,
  mmap's, and integrates with the existing `filter.Pointer` RCU swap.
- Default pod cfg: `source: snapshot-store, url: https://github.com/NSXBet/fastvuln-snapshots/releases/download/current/manifest.json`.

### Phase 5 — Deltas
- Add `modified_id.csv` polling to the orc.
- Build `.dlt` records, publish.
- Pod consumes and applies deltas; LSM-style compaction trigger.

### Phase 6 — Other backends
- `HTTPStore`, `GCSStore`, polish `S3Store` for the new surface.

### Phase 7 — Sigstore signing (optional, security hardening)
- Sign manifest + per-file sha256 with cosign.
- Pod verifies signature against a configured public key.

---

## 8. Cost envelope summary

Numbers grounded in `bench/RAMCOMPARE-ALL.md`.

| Actor | Bandwidth | RAM | CPU |
|---|---|---|---|
| Orc, full rebuild (every 24h) | ~7 GB raw OSV pull + ~3 MB snapshot push | ~50 MB peak | ~30 s wall |
| Orc, delta tick (every 5 min) | ~10 KB modified_id.csv + ~50 changed advisories | < 5 MB | < 1 s |
| Pod cold start | **~3 MB total snapshot pull** (all 44 shards) | **5.41 MB heap** (measured) | < 3 s wall |
| Pod steady state | ~5-10 MB / day (manifest polls + deltas) | flat at 5.41 MB | negligible |

The cost moves from "every pod pulls and parses OSV" to "one orc parses, every
pod consumes a 3 MB pre-baked file." For deployments with more than a handful
of pods, the savings dominate immediately.

### What about the simpler "full-only" mode?

For a v1 MVP it's tempting to skip deltas: orc rebuilds the full every N
minutes, pods pull whenever the manifest sha256 changes. The bench says the
full is **~3 MB serialized for all shards**, so:

- Worst case (npm gets a new advisory every 5 min): 12 full-pulls/hour ×
  3 MB = 36 MB/hour/pod = **~860 MB/day/pod**. Workable but high.
- Realistic case (1-3 advisory changes/hour upstream): 1-3 full-pulls/hour ×
  3 MB = 3-9 MB/hour/pod = **~70-200 MB/day/pod**. Defensible for small fleets.

Deltas drop steady-state bandwidth by ~10×. Recommended once the v1 ships and
proves the pipeline; full-only is a perfectly valid first cut.

---

## 9. Open questions for review

1. **Single orc repo or co-located?** Snapshot store could be a separate repo
   (e.g. `NSXBet/fastvuln-snapshots`) — cleanest separation, public artifacts
   stay out of the code repo. Recommended.
2. **How many full snapshots to retain?** Default 3 (current + 2 previous, for
   rollback). Each is ~3 MB, ~9 MB total in the store.
3. **What if OSV itself is down?** Orc tick is a no-op; pods keep last-known
   good. Already handled by the failure model.
4. **Multi-tenancy** — should the snapshot store be partitionable by org
   (private vuln add-ons)? Probably yes via `SnapshotStore` virtual paths
   (`/<tenant>/manifest.json`). Out of scope for the initial open-source
   release.
