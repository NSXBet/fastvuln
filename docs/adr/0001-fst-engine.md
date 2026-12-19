# ADR-0001: The FST engine — and why bloom and other compact filters don't solve this problem

**Status:** Accepted. The index structure (vellum) is superseded by
[ADR-0023](0023-marisa-package-index.md): package names now live in a MARISA
trie. The packed ranges and the evaluation below are unchanged.

## Context

The problem, stated precisely:

> **Fully in-memory, deterministic check of whether a specific package *version*
> is vulnerable, over the complete OSV.dev catalog — no network on the hot path,
> no registry dependency.**

Concretely: answer `IsKnownVulnerable(shard, package, version)` with

1. **zero false negatives** — a "not vulnerable" must be trustworthy (this gates
   installs / CI / admission), and
2. **zero false positives** — a "vulnerable" must be trustworthy too (no second
   lookup to disambiguate), and
3. **full coverage** — 100% of OSV advisories, including the ~92% that describe
   vulnerable *ranges* (`affected[].ranges[].events[]`) rather than enumerating
   versions, and
4. **no registry/version-list dependency** — work from the OSV dump alone (OSV
   gives ranges, not the set of published versions), so a version published
   *after* the snapshot is still judged correctly, and
5. **a few MB of RAM**, sub-µs per query, in-process.

A vulnerability check is fundamentally a **predecessor query** over an ordered
version space: find the largest range boundary `≤ v`, then read whether the
segment it opens is vulnerable. That requires storing the ordered **boundary
values** and a per-ecosystem **comparator** (semver, with prerelease ordering).

## Decision

Use a per-shard [vellum](https://github.com/blevesearch/vellum) **FST** mapping
package name → a packed list of vulnerable version ranges, evaluated against the
queried version with a semver comparator at lookup time (`internal/fst`,
`cmd/fastvuln`). It indexes both `affected[].ranges[].events[]` (symbolic
intervals) and `affected[].versions[]` (enumerated points → point ranges), so it
covers 100% of advisories. It is deterministic (zero FP **and** zero FN within
the snapshot cursor), needs no registry, and lands npm in ~6 MB / sub-µs.

This is the **only** engine. Earlier iterations of this repo also shipped a
name-only bloom filter as a second "is this name ever in an advisory?" engine;
**it has been removed** because it does not answer the problem above (it is
version-blind), and — as the analysis below shows — no bloom-family or other
compact probabilistic structure can be made to answer it while keeping the
guarantees that matter.

## Why not a bloom filter (name-only)

A bloom answers `MayContain(name)` — membership of a *name* in a set, with zero
false negatives and a tunable false-positive rate, at ~0.4 MB for npm. But it is
**version-blind**: it cannot distinguish a vulnerable `lodash@4.17.20` from a
safe `lodash@4.17.21`. For our problem it can only ever say "this name has
*some* advisory", which forces a second, version-aware lookup for every hit —
i.e. it does not solve the problem, it defers it. Kept around it invites misuse
(treating a name-level "maybe" as a version verdict), so it is gone.

## Why no bloom/AMQ filter can be made version-aware here

A bloom (and cuckoo / quotient / xor8 / binary-fuse) is an approximate **set**:
it attests only the discrete keys you inserted, with one-sided error in the
direction of false *positives*. To make it answer the version question you must
insert every vulnerable `(pkg, version)` **pair** — i.e. **enumerate** the
concrete in-range versions. Two fatal consequences:

- **Coverage collapse without a registry.** OSV enumerates versions for only
  ~8% of advisories; the other ~92% are ranges. Enumerating a range requires the
  package registry's version list — a dependency this design rejects
  ([ADR-0003](0003-osv-source-of-truth.md)). Measured for npm: enumerable
  versions cover only ~8% of advisories, so a pair-based filter built from OSV
  alone tops out there.
- **False negatives even with a registry.** A version published *after* the
  snapshot that falls in an open-ended range (`>=1.0.0`, no fix) was never
  enumerated → the filter says "not vulnerable" → a **false negative**, the one
  error a gate must never make. You cannot enumerate an infinite forward set.

Interval stabbing is a *predecessor* query; membership filters answer the wrong
question with one-sided error in the wrong direction.

## Why no other compact structure beats it either

- **Published probabilistic range filters** (SuRF, Rosetta, bloomRF, Proteus,
  SNARF, Grafite, Memento) solve the **dual** problem — "does a stored *key set*
  intersect a query *range*?" — with their no-false-negative guarantee on
  *emptiness*. Flip the polarity to "is this version vulnerable?" and the
  one-sided error flips into **false negatives**. Most also require a bounded
  integer universe; semver is open-ended (→ enumeration → registry).
- **Segment-tree / dyadic-decomposition bloom** (decompose each interval into
  O(log U) canonical segments, store in a bloom; query the point's ancestors)
  *is* provably zero-FN and registry-free — but the O(log U) blow-up inflates
  247 k npm ranges to 6–32 M filter entries → **~12–57 MB, larger than the FST**,
  and compounds the false-positive rate across the per-query probes.
- **Exact succinct predecessor encodings** (Elias-Fano boundary sequences,
  bit-packed ranks + binary search, sd-vectors) compress the *interval payload*
  to ~1 MB, but the FST's size is dominated by the **package-name layer** (which
  zero-FP requires storing exactly) and the boundary strings — which these
  schemes must keep too. They converge on the same structure (a name→ranges map
  + comparator) at a ~1.3–1.8× win, i.e. they *are* the FST with a different
  container, not a different answer.
- **Architectural alternatives** (a remote query service; ship a tiny name-bloom
  and lazily fetch ranges; resolve at build/CI time) trade RAM for a network
  dependency, an availability/freshness risk, or a fail-open exposure — they
  abandon requirement (1), "fully in-memory, no network on the hot path".

## The information-theoretic floor

Any structure with zero false negatives and false-positive rate ≤ ε must encode
the **breakpoint set** (the distinct version boundaries) up to an ε-fraction of
the domain — a floor of Ω(B) bits in the breakpoint count B. Under the
no-registry constraint, ε can only compress the per-package bookkeeping, **not**
the boundary-string identities (~0.4–0.6 MB for npm, which a query string must
be compared against). So a probabilistic relaxation buys at most a small
constant factor, never an asymptotic win, and only by giving up the FST's bonus
zero-false-*positive* guarantee. The FST sits within a constant factor of this
floor for what it guarantees.

## Alternatives considered (measured, npm shard)

From `bench/cmd/ramcompare` (216 k vulnerable names, 247 k ranges):

| Layout | Serialized | Det.? | Coverage | Verdict |
|---|---:|:-:|---|---|
| **vellum FST (range-aware)** | **~6.2 MB** | **yes (FP=0, FN=0)** | **100%** | **chosen** |
| Name-only bloom @ FPR=0.001 | 0.37 MB | no | names only | version-blind → removed |
| Enumerated-pair bloom | 0.06 MB | no | **8%** (enumerated only) | needs registry for the rest → FN |
| Pair filter materialized via registry | ~250 MB | no | 100% | FN on post-snapshot versions; huge; registry dep |
| Segment-tree bloom | 12–57 MB | FN=0, FP>0 | 100% | larger than the FST |
| Elias-Fano / bit-packed ranks | ~3.4–4.7 MB | yes | 100% | converges on the FST; ~1.5× win, more code |
| Sorted `[]string` + bsearch | 8.74 MB | yes | 100% | simplest, biggest RAM |
| `map[string]struct{}` | 12.51 MB | yes | 100% | naive |
| MARISA-trie / MPHF | ~1.3–1.8 MB | yes/~no | 100% | no Go binding / not truly zero-error |
| raw JSON (all records) | 357 MB | yes | 100% | upper bound |

## Consequences

- One engine, one code path: an FST walk + an interval check, sub-µs, no network,
  no registry. Vellum is immutable, so incremental refresh uses the LSM layering
  in [ADR-0004](0004-lsm-incremental.md).
- The choice is validated against the real OSV corpus by `mise run validate`
  (exact recall, safe-version exclusion, a differential oracle, no false
  positives, determinism).
- Other rejected *layout* alternatives (Roaring, Protobuf/FlatBuffers,
  SQLite/Bolt/Pebble, ZSTD, MPHF) are catalogued in
  [ADR-0007](0007-rejected-alternatives.md).
