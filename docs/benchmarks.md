# Benchmarks

Single page; auto-generated tables live in [`/bench/`](../bench/) and are
referenced from here. All numbers measured, not estimated.

## Top 3 ecosystems (the ones most users care about)

Range-aware engine, 100% advisory coverage. Each row is a single Go process
loading only that shard.

| Loaded shards | Ranges | HeapAlloc | Serialized | Raw OSV dataset |
|---|---:|---:|---:|---:|
| `npm` | 247,147 | 8.45 MB | 6.19 MB | 327.9 MB |
| `PyPI` | 753,611 | 9.03 MB | 6.53 MB | 45.9 MB |
| `Go` | 12,412 | 0.57 MB | 0.21 MB | 17.7 MB |
| **npm + PyPI + Go in one process** | **1,013,170** | **17.55 MB** | **12.93 MB** | 391.5 MB |

Surprises worth noting:

- **PyPI has 3× the ranges of npm** (753k vs 247k) despite ~5× fewer
  unique vulnerable pkgs — Python advisories tend to use many more
  ranges per pkg than npm.
- **Go is essentially free** at 0.57 MB heap. Loading it alongside
  npm+PyPI changes nothing perceptible.
- The aggregate (17.55 MB) is the **sum minus a bit** of the three
  individual numbers — small per-process overhead amortizes across
  shards, but there's no magic compression across them.

Reproduce: `go run ./bench/cmd/ramcompare -ecosystem npm,PyPI,Go`.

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

## All OSV ecosystems aggregated into one Go process

Measured with `fst_ranges` mode loading every shard simultaneously. **The
numbers split sharply by ecosystem type** — language registries are cheap,
distros are not.

| Category | Shards | Ranges | HeapAlloc | Serialized |
|---|---:|---:|---:|---:|
| **Language ecosystems** (npm, PyPI, Maven, Go, RubyGems, NuGet, Cargo, Packagist, Hex, Pub, Hackage, Bitnami, CRAN, Julia, opam, SwiftURL, GitHub Actions, VSCode) | 18 | 2,666,611 | **43.6 MB** | 25.8 MB |
| **Distro ecosystems** (Ubuntu, Debian, Alpine, Red Hat, SUSE, openSUSE, Wolfi, AlmaLinux, Rocky Linux, Chainguard, Mageia, MinimOS, openEuler, Azure Linux, CleanStart, Alpaquita, BellSoft, Echo, Root, Android, GIT, OSS-Fuzz, UVI, GHC, GSD, Linux) | 26 | 77,750,392 | **1,220.5 MB** | 706.1 MB |
| **All 44 combined** | 44 | 80,417,003 | **1,253.9 MB** | 731.9 MB |

### Why distros are so heavy

Ubuntu alone has **62 M ranges, 1,025 MB heap, 583 MB serialized**.
Investigating the OSV data:

- npm: 222k `affected[]` entries, **221k range events** (semver
  `introduced`/`fixed`), 52k enumerated `versions[]`. Range events
  dominate.
- PyPI: 26k `affected[]` entries, 43k range events, **737k enumerated
  versions** (94% of vulnerable intervals).
- Ubuntu: per-release `affected[]` for every distro version × every
  binary-package version explicitly listed in `versions[]`.

Each enumerated version becomes one `kind=2` point range in the index.
That representation is honest — it reproduces what OSV says — but it
makes distros 30–80× heavier per advisory than language registries.

### Which number applies to you

- **Application code scanning** (npm, PyPI, Maven, Go, Cargo, NuGet, …) →
  **~44 MB heap**. Load the 18 language shards and ignore the distros.
- **Container/host image scanning** (also needs Ubuntu, Debian, Alpine,
  RHEL packages) → **~1.25 GB heap**. The distro feeds dominate the cost.
- **Single-language workloads** → see the "Top 3" table above. Loading
  only `npm` is 8.45 MB; only `Go` is 0.57 MB.

Per-shard breakdown auto-generated in
[`/bench/RAMCOMPARE-ALL.md`](../bench/RAMCOMPARE-ALL.md). Raw JSON in
[`/bench/ramcompare-all.json`](../bench/ramcompare-all.json).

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
