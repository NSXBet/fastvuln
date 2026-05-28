# ADR-0003: OSV as the only source of truth

**Status:** Accepted

## Context

Vulnerability data could be sourced from NVD, GitHub Advisory Database,
distro CVE feeds, or OSV. We need:

- A single canonical schema across ecosystems.
- Free, public, no auth.
- Both range-style and enumerated-version advisories.
- An incremental update mechanism (we can't pull a multi-GB dump on every refresh).

## Decision

OSV.dev as the **only** source. Per-shard `all.zip` for full builds,
`modified_id.csv` + individual JSON files for deltas.

Both fields contribute to the index:
- `affected[].ranges[].events[]` → symbolic ranges
- `affected[].versions[]` → enumerated point ranges (`kind=2`)

## Alternatives considered

- **NVD only**: no ecosystem-package mapping; needs CPE matching, which is
  notoriously noisy.
- **GitHub Advisory Database directly**: subset of OSV. OSV already ingests
  it.
- **Distro feeds (RHSA, USN, …)**: needed for OS package coverage. OSV
  already ingests them as shards (`Red Hat`, `Ubuntu`, etc.).
- **Hybrid**: layer multiple sources behind an abstract `Source` interface.
  Defer — OSV's coverage is already 318k vulnerable pkgs across 44 shards.

## Coverage measurement (npm, 2026-05-28)

- 219 741 advisories with at least one `affected[]` entry.
- 247 147 vulnerable ranges extracted (range events + enumerated points).
- **Effective coverage: 100% of OSV-npm advisories.**

The prior 7.7% coverage limitation (composite-pair index, see
[ADR-0002](0002-pkg-keys-range-blob.md)) is resolved by indexing ranges
directly and evaluating against the queried version at lookup time — no
registry version snapshot needed.

## Consequences

- One transport (HTTP GCS bucket), one parser, one schema.
- Adding a new ecosystem = adding its OSV shard to the orc config; the
  builder, store, and pod consumer don't change.
- We inherit OSV's correctness and latency. Any OSV bug is our bug downstream
  until fixed upstream.
