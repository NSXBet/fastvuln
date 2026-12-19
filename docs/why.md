# Why it's built this way

High-level only. Each claim links to the ADR that holds the alternatives,
trade-offs, and benchmark numbers behind the decision.

## The problem

Callers need to know whether **this exact version** they're about to install is
vulnerable, in a Go process, without shipping hundreds of MB of OSV JSON, hitting
a remote service per query, or depending on a package-registry version snapshot.

## The shape of the answer

A per-shard FST mapping package names to a per-package blob of vulnerable ranges;
lookup is a single FST walk followed by an interval check against the queried
version with a semver comparator.

- **FST over a bloom filter or any other compact probabilistic structure** — a
  bloom answers a *name*-membership question, not the *version* question, and no
  bloom-family / range-filter / succinct structure answers the version question
  over the full catalog without enumerating versions (a registry dependency that
  reintroduces false negatives). The FST is deterministic (zero FP, zero FN),
  mmap-friendly, and the smallest measured deterministic option that carries the
  range blob.
  → [ADR-0001: the FST engine, and why not bloom/other filters](adr/0001-fst-engine.md)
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

- **LSM over rebuild-on-every-tick** — the package index is immutable, OSV ships
  `modified_id.csv` (kB scale), and the workload is read-mostly.
  → [ADR-0004: LSM incremental refresh](adr/0004-lsm-incremental.md)
- **Shard-local FSTs, not one global FST** — prefix sharing is intra-shard;
  per-shard independent refresh, parallel mmap, per-shard rollback.
  → [ADR-0005: shard-local FSTs](adr/0005-shard-local-fsts.md)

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
