# ADR-0009: Publish both full snapshots and deltas

**Status:** Accepted

## Context

Pods need cheap cold start *and* cheap steady state. These pull in different
directions:

- Cold start wants **one** download — the smallest complete representation.
- Steady state wants **incremental** updates — only the bytes that changed
  since the last poll.

## Decision

Publish both. The manifest references the latest full plus the chain of
deltas since that full.

- **Full ticks** every 24 h (or forced when delta_log exceeds 5% of base).
- **Delta ticks** every 5 min.
- Pods on cold start: pull one full, then apply any deltas newer than its
  cursor.
- Pods at steady state: poll the manifest; download only new deltas; swap.

## Why not full-only

For a v1 MVP, full-only is tempting (orc rebuilds full every N minutes; pods
pull when sha256 changes). The bench says the full is ~3 MB serialized for
all shards combined, so:

| Scenario | Bandwidth per pod |
|---|---|
| Worst case (npm gets new advisory every 5 min) | 12 × 3 MB/hour = ~860 MB/day |
| Realistic case (1–3 advisory changes/hour) | 3–9 MB/hour = ~70–200 MB/day |

Workable for small fleets, but expensive at scale.

## Why not delta-only

A pod with no full has nothing to apply deltas *to*. Cold start would have to
replay the entire delta history — unbounded and slow.

## Why both wins

| Phase | Bandwidth |
|---|---|
| Cold start | ~3 MB (one full, all shards combined) |
| Steady state | ~5–10 MB / day per pod (deltas only) |

Deltas drop steady-state bandwidth by ~10× vs full-only. Cold start stays
constant.

## Consequences

- The orc publishes two file types (`full/<sha256>.vdb`,
  `deltas/<from>-<to>.dlt`) tracked by one manifest.
- Pod logic has two branches (full-pull vs delta-apply) but the swap
  primitive is the same atomic pointer store.
- Delta files are append-only and associative; replay order is by cursor, not
  fetch order — clients can parallelize the downloads.
