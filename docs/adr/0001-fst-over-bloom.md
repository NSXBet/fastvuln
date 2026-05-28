# ADR-0001: FST engine over bloom filter

**Status:** Accepted

## Context

The original engine (`filter/`) was a bloom filter answering
`(shard, package) → maybe vulnerable`. Two limitations:

1. **Probabilistic** — 0.1% false-positive rate, so callers can't trust a
   positive answer without a second source.
2. **Name-only** — answers nothing about the specific *version* the caller is
   about to install.

We need `(shard, package, version) → vulnerable?` with zero false positives,
minimum RAM, and mmap-friendly persistence.

## Decision

Use **vellum FST** as the package-name dictionary, with per-pkg packed-range
blobs for the version check. Production-ready Go, mmap-friendly, supports
prefix scan, zero FP.

## Alternatives considered

Measured on the npm shard (216 390 unique vulnerable packages):

| Layout | HeapAlloc | Serialized | Det.? | Verdict |
|---|---:|---:|:-:|---|
| Bloom @ FPR=0.001 | 0.63 MB | 0.37 MB | no | current; names only |
| **vellum FST** | **4.26 MB** | **2.46 MB** | yes | **chosen** |
| Front-coded (bucket=8) | 5.38 MB | 2.89 MB | yes | DIY, no dep, prefix-scan OK |
| Blob + `[]uint32` offsets | 6.09 MB | 5.08 MB | yes | simpler, ~2.5× larger |
| Sorted `[]string` + bsearch | 8.74 MB | — | yes | cheapest LOC, biggest RAM |
| `map[string]struct{}` | 12.51 MB | — | yes | naive Go map |
| MARISA-trie | ~1.3–1.8 MB | — | yes | no Go binding, would need CGo |
| ZSTD blocks + trained dict | — | ~1.4 MB | yes | smallest, but 5–50 µs lookup |
| MPHF + 64-bit fingerprint (BBHash) | ~1.8 MB | — | ~no | FPR 2⁻⁶⁴, mathematically not zero |
| Cuckoo / xor8 / binary-fuse | 0.25–0.5 MB | — | no | probabilistic |
| Every record as `[]byte` | 357 MB | — | yes | upper bound |

The 4× RAM ratio over bloom is acceptable in exchange for determinism plus
the version-check capability the bloom couldn't provide.

## Consequences

- Hot path is one FST walk + one interval check. Sub-µs end-to-end.
- Vellum is immutable, so incremental refresh needs the LSM layering in
  [ADR-0004](0004-lsm-incremental.md).
- The legacy bloom engine is preserved at `filter/` for back-compat; FST is
  the recommended default for new deployments.
