# ADR-0002: Package-name keys with per-pkg range blob

**Status:** Accepted

## Context

An earlier draft of the FST POC keyed the index on composite
`(pkg, version)` pairs, sourced from OSV `affected[].versions[]`. Measurement
showed that approach silently skipped advisories without enumerated versions
— ~92% of npm advisories use SEMVER ranges only.

Coverage matters for the use case: callers will install versions OSV never
saw explicitly enumerated.

## Decision

Key the FST on **package names**; the FST value is a packed
`(offset:40 | len:24) uint64` pointing into a per-pkg range blob. The blob
holds both symbolic ranges (`introduced` / `fixed` / `last_affected`) and
enumerated point versions, evaluated at lookup time against the queried
version using a per-ecosystem comparator (SemVer / PEP 440 / …).

## Alternatives considered

| Variant | Coverage | RAM (npm) | Notes |
|---|---|---|---|
| `(pkg, version)` composite pairs in FST | 7.7% of advisories | 0.76 MB | original POC; misses range-only |
| Materialize ranges against registry version snapshot | 100% | ~250 MB | needs ~30M-version registry dump |
| **`pkg → range blob` (chosen)** | **100%** | **8.45 MB** | **deterministic, no registry dep** |

The 11× RAM increase over the composite-pair FST is the price of full
coverage. Still under 10 MB per shard.

## Why per-pkg blob and not a separate index per advisory

OSV duplication: on npm, 216 411 pkgs vs 247 147 ranges vs 219 741 advisories
— ~7× duplication between pkgs and ranges. Indexing on pkg name lets one FST
entry point at a contiguous run of ranges in the blob.

## Consequences

- Lookup composes: `FST.Get(pkg) → unpack(offset,len) → walk ranges → semver eval`.
- Range blob layout: two-tier — fast tier `[0, fixed)` with packed `uint64`
  boundary (~97.8% of npm ranges, ~1.58 MB), slow tier for multi-event /
  `last_affected` / non-zero introduced (~113 KB), prerelease spillover map
  (~1 KB).
- Adds a per-ecosystem semver comparator dependency to the lookup path.
