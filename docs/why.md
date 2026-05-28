# Why it's built this way

High-level only. Each claim links to the ADR that holds the alternatives,
trade-offs, and benchmark numbers behind the decision.

## The problem

Callers need to know whether a **specific version** they're about to install
is vulnerable. They want a deterministic answer, in a Go process, without
shipping hundreds of MB of OSV JSON or hitting a remote service per query.

## The shape of the answer

A per-shard FST mapping package names to a per-package blob of vulnerable
ranges. Lookup is a single FST walk followed by an interval check against the
queried version.

- **FST over a hash set or bloom filter** — deterministic, mmap-friendly,
  smallest measured deterministic option in Go.
  → [ADR-0001: FST over bloom](adr/0001-fst-over-bloom.md)
- **Keys are package names, values are ranges** — collapses the ~7× duplication
  in OSV (npm: 216k pkgs vs 247k ranges) and reuses the per-pkg list across
  many advisories.
  → [ADR-0002: pkg keys with range blob](adr/0002-pkg-keys-range-blob.md)
- **OSV is the only source of truth** — both `affected[].ranges[].events[]`
  and `affected[].versions[]` are indexed, covering 100% of advisories without
  needing a registry version snapshot.
  → [ADR-0003: OSV as source of truth](adr/0003-osv-source-of-truth.md)

## How it stays fresh

LSM-style: immutable base FST + mutable secondary, compacted on a threshold.

- **LSM over rebuild-on-every-tick** — vellum FSTs are immutable, OSV ships
  `modified_id.csv` (kB scale), and the workload is read-mostly.
  → [ADR-0004: LSM incremental refresh](adr/0004-lsm-incremental.md)
- **Shard-local FSTs, not one global FST** — prefix sharing is intra-shard;
  per-shard independent refresh, parallel mmap, per-shard rollback.
  → [ADR-0005: shard-local FSTs](adr/0005-shard-local-fsts.md)
- **No bloom prefilter in front of the FST** — the FST is fast enough on its
  own; the bloom adds RAM and zero latency win.
  → [ADR-0006: drop bloom prefilter](adr/0006-drop-bloom-prefilter.md)

## How it's distributed

A central worker builds; pods consume.

- **GitHub Actions artifact for the POC; GitHub Releases for production.**
  → [ADR-0008: GHA artifact distribution](adr/0008-gha-artifact-distribution.md)
- **Both full snapshots and deltas are published.** Cheap cold start (one
  full) + cheap steady state (deltas).
  → [ADR-0009: full + deltas](adr/0009-full-plus-deltas.md)

## What we *rejected*

Each had a reason; the comparison is in the ADR rather than smeared across the
prose.
→ [ADR-0007: rejected alternatives (Roaring, Protobuf/FlatBuffers, SQLite/Bolt/Pebble, MARISA, ZSTD, MPHF)](adr/0007-rejected-alternatives.md)
