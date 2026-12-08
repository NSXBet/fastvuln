# ADR-0012: Advisory metadata in the bundle, `Lookup`, and the consumer contract

**Status:** Proposed

## Context

`Check` answers vulnerable / not vulnerable / unknown and stops at the first
covering range. That is enough to gate a pod's install, not for a consumer
that has to decide *how* to react: a malicious package must block, an old
low-severity vulnerability usually should not. The bundle (v3) did not keep
what a consumer needs for that decision: the OSV record's aliases, severity
and whether it reports malware were dropped by the builder, and the advisory
id, though stored, was discarded at lookup.

OSV already carries OpenSSF malicious-packages (`MAL-*` ids, ~200k of npm's
advisories), mixed with vulnerabilities: telling them apart is the first
thing a local CLI and a Bun install scanner need.

## Decision

### Bundle v4

- Each shard gets `advisories.meta`: one record per `advisories.dict` entry,
  same order, so the advisory id already in a range row indexes it. A record
  is `kind:u8, severity:u8, alias count:uvarint, aliases (len:uvarint +
  bytes)`, behind a table of `u32` offsets. Lookups decode only the records
  they report; nothing is materialized at load (a Go map of npm's ~220k
  advisories would cost tens of MB of heap the engine does not need).
- Its sha256 is in `ShardMeta.AdvisoriesMetaSha256` like every other file.
- The delta layer (`secondary.bin`) carries each range's metadata, and
  decoding the base for compaction attaches it from the table, so metadata
  survives deltas and compaction with no change to the delta API.
- `Manifest.Source` names the advisory database (`"osv"`); one bundle stream
  holds one source.
- v3 bundles are refused, as every earlier format bump did. The first
  build-full after this ships replaces the live bundle; drift reports the old
  one as incomparable (exit 3) and the publish proceeds.

### Metadata, derived from the OSV record

- `kind`: `malware` when the id or an alias starts with `MAL-`, else `vuln`.
- `severity`: the worst of the `database_specific.severity` label (GHSA:
  LOW, MODERATE, HIGH, CRITICAL) and the CVSS v3 base scores, computed from
  the vectors (spec §7.1, Roundup per Appendix A) and mapped to
  low / medium / high / critical. CVSS v4 vectors are not scored (unknown
  unless a label exists); 0.0 is unknown.
- `aliases`: the record's aliases, sorted. Kept for deduplication and for a
  later CVE-keyed KEV/EPSS join.
- Withdrawn records are still excluded from the index (unchanged).

### Engine

- `Lookup(shard, pkg, version) (Verdict, []Match)`: every advisory whose range
  covers the version, each once, with kind, severity and aliases. Same
  verdict rules as `Check`; matches is non-empty exactly when the verdict is
  vulnerable.
- `Check` keeps its signature and short-circuit (same walk, no allocation on
  a hit): its latency must not regress.
- The shard name stays the ecosystem: it selects the version comparator.
  More sources mean more bundle streams, not `<source>/<eco>` shards.

### Consumer contract (the CLI, the Bun scanner)

Freshness of the local database, computed from the stream pointer's
`verified_at`:

| Status | Meaning |
|---|---|
| `fresh` | `now − verified_at ≤ max age` |
| `stale` | older than max age; findings are still reported |
| `missing` | no local database |

Per query, `unknown` carries a reason: `unsupported_ecosystem`,
`unparseable_version`, `unevaluable_range`, or `no_database` (the shard for
that ecosystem is not in the local database).

`check --json` output is versioned (`schema_version: 1`,
[`docs/schema/check-output.v1.json`](../schema/check-output.v1.json)).

Exit codes:

| Code | Meaning |
|---|---|
| 0 | every query answered, nothing found |
| 1 | at least one finding (wins over everything else: a finding is actionable even from a stale database) |
| 2 | could not answer: database missing, stale past `--max-age`, or an `unknown` under `--strict` |

Deduplication happens after matching and never across kinds: two advisories
that alias each other collapse into one finding that keeps every id, and
the finding takes the worst kind (malware over vuln) and the worst severity.
Matching ranges are never merged, because aliased advisories do not
necessarily list the same ranges.

## Alternatives considered

- **Metadata as a JSON sidecar per shard.** npm's would be ~10 MB and must be
  parsed (or held as a map) at load; the offset table costs a few MB and no
  load time.
- **One shard per (source, ecosystem).** Breaks the comparator selection and
  the "missing shard" check, and puts every source on one publish cadence;
  the council review rejected it.
- **Computing kind and severity at lookup from the advisory id.** Works for
  `MAL-*` ids only; aliases and severity are not in the id.

## Consequences

- Bundle size grows by the metadata table (measured in `docs/benchmarks.md`).
- The `validate` harness checks `Lookup` against an independent oracle on
  the real OSV corpus, including after the delta round trip.
- `drift` compares metadata too: a chain that lost an advisory's malware kind
  is reported like one that lost a range.
- Consumers that only call `Check` are unaffected beyond the format bump.
