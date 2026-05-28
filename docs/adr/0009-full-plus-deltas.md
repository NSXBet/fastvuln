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
pull when sha256 changes). Using the npm shard's measured size (6.19 MB
serialized, range-aware) as a single-shard baseline:

| Scenario | Bandwidth per pod (npm only) |
|---|---|
| Worst case (new advisory every 5 min) | 12 × 6 MB/hour = ~1.7 GB/day |
| Realistic case (1–3 changes/hour upstream) | 6–18 MB/hour = ~150–430 MB/day |

(The all-44 aggregate in `fst_ranges` mode is not yet measured — the
multipliers above grow with whatever that number turns out to be.) Workable
for small fleets, but expensive at scale.

## Why not delta-only

A pod with no full has nothing to apply deltas *to*. Cold start would have to
replay the entire delta history — unbounded and slow.

## Why both wins

| Phase | Bandwidth (npm shard) |
|---|---|
| Cold start | 6.19 MB (one full) |
| Steady state | ~5–10 MB / day per pod (deltas only) |

Deltas drop steady-state bandwidth by roughly an order of magnitude vs
full-only. Cold start stays constant. The all-44 aggregate is not yet
measured for `fst_ranges`; npm dominates so the multiplier on cold-start is
expected to be modest.

## Consequences

- The orc publishes two file types (`full/<sha256>.vdb`,
  `deltas/<from>-<to>.dlt`) tracked by one manifest.
- Pod logic has two branches (full-pull vs delta-apply) but the swap
  primitive is the same atomic pointer store.
- Delta files are append-only and associative; replay order is by cursor, not
  fetch order — clients can parallelize the downloads.
