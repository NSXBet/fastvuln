# ADR-0007: Rejected alternatives

**Status:** Accepted

Designs we considered and rejected, each with a concrete reason. Grouped to
keep the main docs readable.

## Roaring bitmaps

| Variant | Result | Verdict |
|---|---|---|
| Roaring over enumerated `(pkg, version)` pairs | ~2 MB but **incomplete** — 95%+ of npm advisories use SEMVER ranges, not `versions[]` | Rejected — coverage |
| Roaring over expanded ranges vs npm registry | ~250 MB total (needs the ~30M-version registry snapshot as dictionary) | Rejected — size |
| Treemap per-pkg | ~15 MB; needs per-pkg version dictionary; can't answer for versions not in dict | Rejected — size + coverage |
| Roaring run-containers over packed-u64 | ~4.2 MB — but mathematically equivalent to sorted u64 intervals (run-container ≡ sorted intervals) with ~5–10% header overhead | Rejected — net loss vs the chosen design |

Where Roaring **would** win: bulk lockfile scans (set intersection). Not the
per-query hot path. We can add it later for that workload without affecting
the per-query engine.

## Protobuf / FlatBuffers / Cap'n Proto

- **Protobuf / MessagePack / CBOR**: parse into Go structs → heap allocation.
  Same or worse than current JSON. No RAM reduction.
- **FlatBuffers / Cap'n Proto**: zero-copy mmap is good, but you still need
  an index. Hand-rolled `[]byte` + `[]uint32` offsets beats them by ~10–20%
  (no vtable overhead) and is simpler.

## SQLite / Bolt / Pebble / Badger

Page-level overhead dwarfs the actual payload (we're at ~12 B/pkg; SQLite
would be ~50+). Worth it only for arbitrary range scans on payload — we don't
need that.

## MARISA-trie

> Reversed by [ADR-0023](0023-marisa-package-index.md): a pure-Go MARISA trie
> now exists, so the cost below no longer applies.

~1.3–1.8 MB measured for the dictionary alone — smaller than vellum. **No Go
binding**; would require a CGo wrapper. Rejected on operational cost (CGo
toolchain, cross-compile complexity, dependency surface) outweighing the
~3 MB RAM savings.

## ZSTD blocks + trained dictionary

~1.4 MB serialized — smallest deterministic option measured. Lookup costs
5–50 µs (decompress one 4 KB block). Rejected on latency; we want sub-µs.

## MPHF + 64-bit fingerprint (BBHash)

~1.8 MB, effective FPR 2⁻⁶⁴ (practically zero, mathematically not). Rejected
because the deterministic guarantee is a stated requirement and "almost zero
FP" doesn't satisfy it. A scanner that's deterministic except in 1-in-2⁶⁴
queries is operationally indistinguishable from one that's deterministic,
but it can't be *proven* in tests.

## Cuckoo / xor8 / binary-fuse filters

0.25–0.5 MB — smallest of all. Probabilistic; same disqualification as bloom
for the version-check use case.

## Materialize ranges against a registry version snapshot

Pre-expand every range into the set of registry versions it covers, then
index those pairs. ~250 MB total. Rejected on size and operational fragility
(needs a continuously-refreshed registry snapshot to avoid drift).
