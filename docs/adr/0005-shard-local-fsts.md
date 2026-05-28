# ADR-0005: Shard-local FSTs, not one global FST

**Status:** Accepted

## Context

We could build either:

1. One FST per OSV ecosystem (44 small FSTs).
2. One global FST keyed on `eco:pkg`.

Total bytes are roughly equal — the FST's prefix sharing exploits intra-shard
patterns (`@types/` in npm, `django-` in PyPI), which the `eco:` prefix
doesn't change.

## Decision

**Per-shard FSTs**, one bundle per ecosystem.

## Why

A global FST blocks three properties we want:

1. **Independent refresh cadence** — npm churns hourly; `GHC` once a year.
   Per-shard, we re-compact only what changed.
2. **Parallel mmap** — pods that scope to `{npm, PyPI, Maven, Go}` mmap four
   files; a global FST forces the full footprint.
3. **Per-shard rollback** — if one shard's build is bad we can roll back just
   that file. A global FST is all-or-nothing.

## Combined-process footprint stays small

Measured across all 44 OSV ecosystems loaded into one Go process:

- 5.41 MB HeapAlloc, 6.72 MB HeapInuse, **3.26 MB serialized**.
- Heaviest shard (`npm`): 4.25 MB heap on its own.
- Long tail (43 other shards combined): +1.15 MB heap.

The cost of "many small FSTs" instead of "one big FST" is negligible at our
scale.

## Consequences

- Bundle is a tarball of per-shard files, not a single blob.
- The orc parallelizes per-shard (`min(N, 8)` workers).
- Pod cold-start budget scales linearly with the number of shards loaded
  (~50 ms mmap+CRC per shard).
