# fastvuln

Deterministic `(package, version) → vulnerable?` lookup, served from a few MB of RAM.

## Why

Bloom filters answer "is this package name in any advisory?" — but callers
actually need to know whether the **specific version** they're about to install
is affected. fastvuln-FST indexes package names → vulnerable version ranges,
evaluated against the queried version using a per-ecosystem semver comparator.
Result: 100% advisory coverage (including the ~92% range-only advisories that
materialization-based designs skip), deterministic, no registry snapshot
dependency, no false positives.

## Benchmarks

<!-- BENCH_TABLE_START -->
| Mode | Entries | HeapAlloc | Serialized | Coverage | Notes |
|---|---:|---:|---:|---|---|
| bloom (probabilistic) | 34,539 pairs | 0.32 MB | 0.06 MB | enumerated only (8%) | 0.1% FP rate |
| FST exact pairs | 34,539 pairs | 0.76 MB | 0.38 MB | enumerated only (8%) | deterministic, range-only advisories miss |
| **`fst_ranges` (range-aware)** | **247,147 ranges** | **8.45 MB** | **6.19 MB** | **100% of 219,741 advisories** | **deterministic, this POC** |
| raw JSON (all records) | 219,742 | 356.92 MB | — | 100% | reference worst-case |
<!-- BENCH_TABLE_END -->

> Numbers are measured on npm @ 2026-05-28. `make ram-compare` regenerates this
> table against current OSV data; the script in Phase 6.3 substitutes it in.
> The headline row is `fst_ranges`: 11× the RAM of the exact-pair FST in
> exchange for full coverage. The prior plan revision shipped the 8% row as
> "the POC" — that's why this document was revised.

Reproduce: `make ram-compare`. See [bench/RAMCOMPARE-ALL.md](bench/RAMCOMPARE-ALL.md) for all 44 OSV ecosystems.

## Use the library

```go
engine, _ := fst.OpenFromGitHubArtifact(ctx, fst.Config{
    Repo:   "NSXBet/fastvuln",
    Token:  os.Getenv("GITHUB_TOKEN"),
    Shards: []string{"npm"},
})
defer engine.Close()
if engine.IsKnownVulnerable("npm", "lodash", "4.17.20") { ... }
```

## Run your own worker

Two GitHub Actions handle the data:

- **`build-fst-full`** — full rebuild from OSV ZIP. Extracts ranges from
  `affected[].ranges[].events[]` and point versions from `affected[].versions[]`
  into the per-pkg range blob. Runs weekly + manual.
- **`build-fst-delta`** — incremental from `modified_id.csv`. Same extraction
  logic, applied to touched pkgs. Runs hourly.

Both publish to the same GHA artifact `fastvuln-fst-bundle`. Test locally:

```bash
make act-build-fst    # runs WF1 via act
make act-delta-fst    # runs WF2 via act
```

## Reproduce benchmarks

```bash
make ram-compare          # bloom vs FST on (pkg,version) workload (~2 min)
make ram-compare-all      # all 44 OSV ecosystems (~15 min first time)
make lsm-bench            # secondary LSM structure comparison
```

## Architecture

See [bench/DESIGN.md](bench/DESIGN.md) for the design rationale, [bench/DEPLOY.md](bench/DEPLOY.md) for the deployment model, and [bench/FST-POC-PLAN.md](bench/FST-POC-PLAN.md) for the implementation contract.

## Legacy bloom-based engine

The original bloom-filter engine is preserved at `filter/`. It answered the
name-only question; the FST engine answers the `(name, version)` question and
is the recommended default for new deployments. See [docs/legacy-bloom.md](docs/legacy-bloom.md) for migration notes.
