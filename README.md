# fastvuln

Deterministic `(package, version) → vulnerable?` lookup, served from a few MB
of RAM.

## What it does

A Go library and CLI that answers:

```
IsKnownVulnerable(shard, package, version) bool
```

- Deterministic — zero false positives, zero false negatives within the
  snapshot's cursor.
- Sub-µs per query, in-process, no network, no locks on the hot path.
- 5.41 MB heap to hold **every** OSV ecosystem in one Go process; 3.26 MB
  serialized on disk.

## What it solves

Bloom filters and similar probabilistic structures answer *"is this package
name in any advisory?"*. Callers actually need *"is the specific version I'm
about to install affected?"*.

fastvuln-FST indexes package names → vulnerable version ranges, evaluated
against the queried version using a per-ecosystem semver comparator.
Result: **100% advisory coverage** (including the ~92% range-only advisories
that materialization-based designs skip), deterministic, no registry
snapshot dependency.

## Quick start

```go
engine, _ := fst.OpenFromGitHubArtifact(ctx, fst.Config{
    Repo:   "NSXBet/fastvuln",
    Token:  os.Getenv("GITHUB_TOKEN"),
    Shards: []string{"npm"},
})
defer engine.Close()
if engine.IsKnownVulnerable("npm", "lodash", "4.17.20") { ... }
```

## Benchmarks

<!-- BENCH_TABLE_START -->
| Mode | Entries | HeapAlloc | Serialized | Coverage | Notes |
|---|---:|---:|---:|---|---|
| bloom (probabilistic) | 34,539 pairs | 0.32 MB | 0.06 MB | enumerated only (8%) | 0.1% FP rate |
| FST exact pairs | 34,539 pairs | 0.76 MB | 0.38 MB | enumerated only (8%) | deterministic, range-only advisories miss |
| **`fst_ranges` (range-aware)** | **247,147 ranges** | **8.45 MB** | **6.19 MB** | **100% of 219,741 advisories** | **deterministic, this POC** |
| raw JSON (all records) | 219,742 | 356.92 MB | — | 100% | reference worst-case |
<!-- BENCH_TABLE_END -->

Measured on npm @ 2026-05-28. Reproduce with `make ram-compare`. Full
methodology and all 44 OSV ecosystems in [`docs/benchmarks.md`](docs/benchmarks.md).

## Documentation

| If you want… | Read |
|---|---|
| **How it works** (mechanics) | [`docs/how-it-works.md`](docs/how-it-works.md) |
| **Why it's built this way** | [`docs/why.md`](docs/why.md) |
| **Benchmarks** | [`docs/benchmarks.md`](docs/benchmarks.md) |
| **Deployment** | [`docs/deployment.md`](docs/deployment.md) |
| **Specific past decisions** | [`docs/adr/`](docs/adr/) |
| **Legacy bloom engine** | [`docs/legacy-bloom.md`](docs/legacy-bloom.md) |

The split is intentional: `how-it-works.md` answers *what happens at
runtime*; ADRs answer *why we chose that over the alternatives*. They don't
mix.

## Run your own worker

Two GitHub Actions handle the data:

- **`build-fst-full`** — full rebuild from OSV ZIP. Weekly + manual.
- **`build-fst-delta`** — incremental from `modified_id.csv`. Hourly.

Both publish to artifact `fastvuln-fst-bundle`. Test locally:

```bash
make act-build-fst    # runs WF1 via act
make act-delta-fst    # runs WF2 via act
```

## Legacy bloom-based engine

The original bloom-filter engine is preserved at `filter/`. It answered the
name-only question; the FST engine answers the `(name, version)` question
and is the recommended default for new deployments. See
[`docs/legacy-bloom.md`](docs/legacy-bloom.md) for migration notes.
