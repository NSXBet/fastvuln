# Benchmarks

Single page; auto-generated tables live in [`/bench/`](../bench/) and are
referenced from here. All numbers measured, not estimated.

## Headline (npm, 2026-05-28)

<!-- BENCH_TABLE_START -->
| Mode | Entries | HeapAlloc | Serialized | Coverage | Notes |
|---|---:|---:|---:|---|---|
| bloom (probabilistic) | 34,539 pairs | 0.32 MB | 0.06 MB | enumerated only (8%) | 0.1% FP rate |
| FST exact pairs | 34,539 pairs | 0.76 MB | 0.38 MB | enumerated only (8%) | deterministic, range-only advisories miss |
| **`fst_ranges` (range-aware)** | **247,147 ranges** | **8.45 MB** | **6.19 MB** | **100% of 219,741 advisories** | **deterministic, this POC** |
| raw JSON (all records) | 219,742 | 356.92 MB | — | 100% | reference worst-case |
<!-- BENCH_TABLE_END -->

Read this row by row: each row is the same workload, different storage. The
headline is the **`fst_ranges`** row — 11× the RAM of the exact-pair FST in
exchange for full coverage of OSV (the prior POC silently skipped ~92% of
advisories that use ranges).

## All 44 OSV ecosystems combined

> ⚠️ The numbers currently in [`/bench/RAMCOMPARE-ALL.md`](../bench/RAMCOMPARE-ALL.md)
> (5.41 MB heap / 3.26 MB serialized) are for the **pkg-name-only FST** —
> the dictionary layer in isolation, without the range blob, without the
> version evaluator. It is the cost of holding "is this pkg in OSV at all?"
> for every shard, not the cost of the full engine.
>
> The range-aware `fst_ranges` engine — the one that actually answers
> `(shard, pkg, version)` — has only been measured **per shard** (npm:
> 8.45 MB heap, 6.19 MB serialized, see the headline table above). The
> all-44 aggregate in `fst_ranges` mode is not yet measured; the
> [FST POC plan](../bench/FST-POC-PLAN.md) carries this as an open item with
> a target of < 100 MB heap. To produce the real number, extend
> `bench/cmd/ramcompare` to load `fst_ranges` for every shard in the
> aggregate path and re-run `make ram-compare-all`.

What we *do* know from the per-shard numbers above:

- npm (the heaviest, range-aware): 8.45 MB heap, 6.19 MB serialized.
- Per the old enumerated-pairs measurement, npm dominates by ~1.5 orders of
  magnitude over the next-heaviest shard (Red Hat). The same shape should
  hold for `fst_ranges` — the aggregate is likely dominated by npm.

Per-shard breakdown (enumerated-pairs FST, for reference) auto-generated in
[`/bench/RAMCOMPARE-ALL.md`](../bench/RAMCOMPARE-ALL.md).

## Secondary structure (LSM mutable layer)

Bench: keys = `pkg\x00version` composites, isolated subprocess per (mode,
size). Reproduce: `make lsm-bench`. Full table in
[`/bench/lsm-secondary.json`](../bench/lsm-secondary.json).

| N | `map` | `sorted_slice` | `skiplist_diy` |
|---:|---|---|---|
| 100 | 0.17 MB / 26 ns hit | 0.17 MB / 55 ns hit | 0.19 MB / 70 ns hit |
| 1 000 | 0.24 MB / 14 ns hit | 0.21 MB / 67 ns hit | 0.34 MB / 107 ns hit |
| 10 000 | 0.82 MB / 11 ns hit | 0.55 MB / 110 ns hit | 1.81 MB / 214 ns hit |
| 100 000 | 5.99 MB / 9 ns hit | 4.19 MB / 277 ns hit | 16.41 MB / 362 ns hit |

**Choice at the 10 000 operating threshold**: `map[string]struct{}`. Every
query pays the secondary lookup; the modest RAM premium over `sorted_slice`
(~0.26 MB) is irrelevant against a per-shard FST baseline of multiple MB.
Decision in [ADR-0004](adr/0004-lsm-incremental.md).

## How production scanners compare _(from-memory, unverified)_

| Tool | Storage | RAM | Notes |
|---|---|---|---|
| OSV-Scanner | JSON in memory | raw × 3 | naive |
| govulncheck | lazy JSON | tiny | Go ecosystem ~1000× smaller |
| Trivy | BoltDB, mmap'd | 500 MB – 1 GB | disk-bound |
| grype | SQLite via grype-db | 200 – 400 MB | disk-bound |
| Snyk CLI | thin client → server | n/a | no local store |
| dependency-check | H2 on disk | hundreds of MB | full SQL |

**None target sub-5 MB in-process.** fastvuln-FST would be the smallest
deterministic in-memory vuln engine published.

## Reproduce

```bash
make ram-compare          # single shard, all layouts, ~2 min
make ram-compare-all      # all 44 OSV ecosystems, ~15 min first time
make lsm-bench            # secondary LSM structure comparison
RAMCOMPARE_ECO=PyPI make ram-compare
```

OSV dumps are cached under `$BENCH_CACHE` (default
`$TMPDIR/fastvuln-ramcompare-cache`). First run downloads ~7 GB total across
every ecosystem; subsequent runs reuse the cache.

CI: `.github/workflows/ram-compare.yml` runs weekly + on-demand and uploads
the markdown + JSON.

## CI reproducibility notes

For byte-identical snapshots across runs:

- Sort keys explicitly before `vellum.Insert` (map iteration is randomized).
- Pin `vellum` version in `go.mod`.
- Round `builtAt` in the manifest to the source `modified` cursor, not wall
  clock.
- `encoding/json` already sorts `map[string]X` keys by default.
