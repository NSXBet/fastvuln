// Package fastvuln answers "is this package version vulnerable?" — deterministic,
// fully in memory, sub-µs, from the complete public OSV.dev catalog.
//
// The engine is a per-shard FST mapping a package name to its packed list of
// vulnerable version ranges, evaluated against the queried version with a
// per-ecosystem semver comparator: zero false positives, zero false negatives,
// 100% advisory coverage, and no package-registry dependency. The pieces:
//
//   - internal/fst                 — the FST engine (builder, bundle, engine, ranges, delta)
//   - cmd/fastvuln                 — the build-full / apply-delta worker
//   - internal/pkg/osvhttp, osvfetch — OSV ingest (all.zip, modified_id.csv, records)
//
// Why an FST and not a bloom filter or another compact probabilistic structure
// (none can answer the version question over the full catalog without a registry,
// which reintroduces false negatives): docs/adr/0001-fst-engine.md.
//
// See README.md to get started.
package fastvuln
