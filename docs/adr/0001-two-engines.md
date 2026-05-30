# ADR-0001: Two engines — range-aware FST and name-only bloom

**Status:** Accepted

## Context

A vulnerability lookup that lives in-process, with no network on the hot path,
can be asked two genuinely different questions:

1. **"Is *this specific version* of this package vulnerable?"** — what an
   install gate, a CI check, or an admission controller actually needs.
2. **"Has *this package name* ever appeared in an advisory?"** — a cheap front
   door: most names a build touches are clean, and a `no` lets you skip a
   heavier check entirely.

These pull the design in opposite directions. Question 1 wants a version-aware,
deterministic structure (zero false positives, so a positive is trustworthy on
its own). Question 2 wants the smallest, fastest possible "definitely-clean"
test, and can tolerate a rare false "maybe" because something heavier sits
behind it.

Trying to serve both from one structure means either carrying version ranges
you don't need (expensive for the pre-filter case) or giving up the version
answer (useless for the gate case).

## Decision

Ship **two independent engines**, each tuned for one question, from the same
OSV source and the same build tooling:

- **FST engine** (`internal/fst`, `cmd/fastvuln-fst`) — a per-shard
  [vellum](https://github.com/blevesearch/vellum) FST mapping package name →
  packed list of vulnerable version ranges. Answers
  `IsKnownVulnerable(shard, pkg, version)` deterministically: **zero false
  positives, zero false negatives** within the snapshot cursor. Indexes both
  `affected[].ranges[].events[]` and `affected[].versions[]`, so it covers
  100% of advisories — including the ~92% that describe ranges rather than
  enumerating versions.

- **Bloom engine** (`filter`, `cmd/fastvuln-bloom`) — a per-shard bloom filter
  over package names. Answers `MayContain(shard, pkg)`: **zero false
  negatives**, tunable false-positive rate (default 0.1%). Name-only, ~15× less
  RAM than the FST.

Neither is "legacy" and neither is a migration target for the other; they are
co-equal options. A caller picks the one that matches its question, or runs the
bloom as a tiny negative cache in front of the FST (they do not chain
internally — see [ADR-0006](0006-bloom-and-fst-independent.md)).

## Alternatives considered

For the FST engine specifically, measured on the npm shard (216 643 unique
vulnerable package names; the FST also stores 247 k ranges):

| Layout | HeapAlloc | Serialized | Det.? | Verdict |
|---|---:|---:|:-:|---|
| Bloom @ FPR=0.001 | 0.63 MB | 0.37 MB | no | the **name-only engine** — shipped, not rejected |
| **vellum FST** | **8.45 MB** | **6.19 MB** | yes | **the range-aware engine** |
| Front-coded (bucket=8) | — | — | yes | DIY, no dep, prefix-scan OK |
| Blob + `[]uint32` offsets | — | — | yes | simpler, ~2.5× larger |
| Sorted `[]string` + bsearch | 8.74 MB | — | yes | cheapest LOC, biggest RAM, names only |
| `map[string]struct{}` | 12.51 MB | — | yes | naive Go map, names only |
| MARISA-trie | ~1.3–1.8 MB | — | yes | no Go binding, would need CGo |
| ZSTD blocks + trained dict | — | ~1.4 MB | yes | smallest, but 5–50 µs lookup |
| MPHF + 64-bit fingerprint (BBHash) | ~1.8 MB | — | ~no | FPR 2⁻⁶⁴, mathematically not zero |
| Cuckoo / xor8 / binary-fuse | 0.25–0.5 MB | — | no | probabilistic, names only |
| Every record as `[]byte` | 357 MB | — | yes | upper bound |

vellum won the *deterministic, version-aware* slot: production-ready Go,
mmap-friendly, prefix scan, zero FP, smallest measured deterministic option
that also carries the range blob. The bloom is the best fit for the *smallest,
fastest name-only* slot — which is why it is kept as a first-class engine
rather than discarded.

## Consequences

- Two code paths to maintain, but each is small and single-purpose, and they
  share OSV ingest (`osvfetch`, `internal/pkg/osvhttp`) and the delta cursor
  machinery.
- FST hot path is one walk + one interval check, sub-µs. Bloom hot path is one
  bitset probe, ~20 ns.
- Vellum is immutable, so the FST's incremental refresh needs the LSM layering
  in [ADR-0004](0004-lsm-incremental.md); the bloom's append-only nature makes
  its delta trivial (a name once flagged stays flagged).
- Both engines are validated against the real OSV corpus by `make validate`
  (zero false negatives / on-target FPR for the bloom; exact recall and zero
  false positives for the FST).
