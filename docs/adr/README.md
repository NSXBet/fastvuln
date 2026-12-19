# Architecture Decision Records

Each ADR captures one decision: the context, the alternatives, why we chose
this one. Stable once accepted — if a decision is reversed, supersede the ADR
with a new one rather than rewriting it.

| # | Title | Status |
|---|---|---|
| [0001](0001-fst-engine.md) | The FST engine — and why bloom and other compact filters don't solve this problem | Accepted; index structure superseded by ADR-0023 |
| [0002](0002-pkg-keys-range-blob.md) | Package-name keys with per-pkg range blob | Accepted |
| [0003](0003-osv-source-of-truth.md) | OSV as the only source of truth | Accepted |
| [0004](0004-lsm-incremental.md) | LSM-style incremental refresh | Accepted |
| [0005](0005-shard-local-fsts.md) | Shard-local FSTs, not a global FST | Accepted |
| [0007](0007-rejected-alternatives.md) | Rejected alternatives (Roaring, PB, SQLite, …) | Accepted |
| [0008](0008-gha-artifact-distribution.md) | GH Actions artifact (POC) → GH Releases (prod) | Production half superseded by ADR-0010 |
| [0009](0009-full-plus-deltas.md) | Publish both full snapshots and deltas | Accepted |
| [0010](0010-s3-distribution.md) | S3: content-addressed bundles behind a conditional pointer | Proposed |
| [0011](0011-oci-registry-distribution.md) | OCI registry (GHCR) as the public bundle stream | Proposed |
| [0012](0012-advisory-metadata-and-lookup.md) | Advisory metadata in the bundle (v4), `Lookup`, and the consumer contract | Proposed |
| [0013](0013-local-database.md) | The local database behind `fastvuln sync` | Proposed |
| [0014](0014-sdk-layout.md) | fastvuln is an SDK first; the CLI is a thin shell over it | Proposed |
| [0015](0015-monorepo-layout.md) | A Turborepo monorepo: Go in packages/ and apps/, joined by go.work | Proposed |
| [0016](0016-incremental-compressed-sync.md) | A stream stores each file of the bundle compressed, and a sync downloads only what changed | Proposed |
| [0017](0017-install-proxy.md) | An opt-in local proxy checks what an install downloads | Proposed |
| [0018](0018-local-metrics-phases.md) | The local metrics log records each command's phases, at no measurable cost | Proposed |
| [0019](0019-data-sources.md) | One local database per advisory source | Proposed |
| [0020](0020-exceptions.md) | Scoped advisory exceptions with expiry | Proposed |
| [0021](0021-wrapper-source-builds.md) | Restrict source builds in checked Python installs | Proposed |
| [0022](0022-protection-contract.md) | State the install protection boundary per command | Proposed |
| [0023](0023-marisa-package-index.md) | Index package names with a MARISA trie | Proposed |

## Template

```markdown
# ADR-NNNN: Title

**Status:** Proposed | Accepted | Superseded by ADR-XXXX

## Context
What problem are we solving? What constraints apply?

## Decision
The choice, stated plainly.

## Alternatives considered
Each with measured numbers or concrete reasons.

## Consequences
What gets easier, what gets harder, what stays open.
```
