# FST POC — Implementation Plan

> **Status:** revised 2026-05-28 after range-aware bench landed (`fst_ranges`
> mode in `bench/cmd/ramcompare/main.go`). This document is the contract for
> the implementation session — no re-grilling on the surviving decisions.
> Decisions that **changed** vs the prior revision are flagged with a 🔄 in
> the table below; rationale is the empirical measurement that 92.3% of OSV
> npm advisories are range-only and the prior plan therefore covered only
> 7.7% of advisories. The new design covers 100% by indexing ranges
> directly, at ~11x the RAM (still &lt; 10 MB per shard).

---

## Mission

Ship a **deterministic, FST-based vulnerability lookup engine** in a new
subpackage `internal/fst/`, **in parallel** to the existing bloom code (which
stays untouched). A GitHub Actions **worker** builds the FST from OSV data,
publishes it as a GHA artifact, and a second workflow keeps it fresh via
incremental `modified_id.csv` polling. The library consumer downloads the
artifact and answers:

```
IsKnownVulnerable(shard, package, version) bool
```

— deterministic, zero false positives, **100% advisory coverage**, ~sub-µs
lookup. RAM is the sum across shards (single-shard npm target: &lt; 10 MB heap,
measured 8.45 MB).

**The key claim that drives every decision below:** what callers actually need
is `(shard, package, version) → vulnerable?`. The bloom-based predecessor
answered only `(shard, package) → maybe`, which forced callers to do their own
version intersection. The FST indexes **package names**, with values pointing
into a per-package blob of vulnerable ranges; the lookup evaluates the queried
version against those ranges using a per-ecosystem comparator (SemVer / PEP
440). This covers both enumerated `versions[]` and range-only advisories (the
~92% the original POC silently skipped) without needing a registry version
snapshot.

---

## Decisions locked (do NOT re-grill)

| # | Decision | Rationale |
|---|---|---|
| 1 | **POC location**: new subpackage `internal/fst/` | Coexists with bloom. Smaller blast radius, ship faster, deprecate bloom later if FST proves itself. |
| 2 🔄 | **FST content**: `pkg_name` keys → packed value `(offset:40 \| len:24)` into a per-pkg range blob | Indexing pkg names (not composite pairs) collapses ~7x duplication (npm: 216k unique pkgs vs 247k ranges) and lets the value point at a contiguous range list. The lookup composes FST.Get → blob walk → per-ecosystem semver eval. This is the design the 5-agent research (interval structures, version encoding, scanner architecture survey, compact encodings, two-stage lookup) converged on; see commit `ac2cf70`. |
| 3 🔄 | **Source of advisory data**: OSV `affected[].ranges[].events[]` **and** `affected[].versions[]` | Both contribute to the index: range events (`introduced` / `fixed` / `last_affected`) become symbolic ranges; enumerated `versions[]` become point ranges (`kind=2`). **Measured coverage (npm, 2026-05-28)**: 247,147 ranges from 219,741 advisories — effectively 100% of OSV-npm advisories with at least one affected[] entry. The prior 7.7% limitation is **resolved**: no registry version snapshot needed, because we evaluate symbolic ranges against the queried version at lookup time using a per-ecosystem comparator. |
| 4 | **Delta apply**: **LSM** — vellum FST (immutable base) + secondary (mutable) | User requirement: "atualização incremental sem rebuild a cada tick". The secondary holds new pkgs (full range list) **and** new ranges for existing pkgs (re-emitted full list — see Phase 2.3). |
| 5 | **Secondary structure**: TBD via dedicated benchmark | See [Phase 2.1](#phase-21-bench-secondary-lsm-structures). User explicitly asked for empirical decision, not handwaved. Bench keyed on `pkg_name` (one delta per pkg, payload = serialized range list). |
| 6 | **Storage**: GitHub Actions artifacts (both state AND public dump) | User chose "Tudo em GHA artifact" knowingly of the GH-token / 90-day-retention tradeoffs. |
| 7 | **Repo**: same repo (`NSXBet/fastvuln`) | Less repo overhead. Artifacts attached to runs in the same repo. |
| 8 | **Ecosystems**: configurable input on workflow, default `npm` | Generic worker, focused POC default. |
| 9 | **Mode**: worker mode only (lib consumes pre-built bundle) | Avoids OSV bandwidth bottleneck (~100 GB/3 months/pod in lib-mode). Lib-mode auto-poll = phase 2. |
| 10 | **Cron**: WF1 weekly (`0 3 * * 0`) + manual; WF2 hourly (`0 * * * *`) | WF1 = full reset/safety net. WF2 = near-real-time delta. |
| 11 🔄 | **Compaction trigger**: threshold-based, default **2 000 dirty pkgs** in secondary (≈ 1% of npm pkg count) | Secondary is keyed on pkg, not on individual ranges. A "dirty" pkg = at least one advisory changed for it since the last compaction. Configurable via flag. |
| 12 | **Tombstones**: ignore in POC | OSV rarely removes advisories. WF1 weekly reset handles state drift. |
| 13 | **API surface**: minimal — 3 functions | `OpenFromGitHubArtifact(ctx, Config)`, `engine.IsKnownVulnerable(shard, pkg, version) bool`, `engine.Close()`. **Signature unchanged**; internals now invoke the range evaluator instead of an exact-match FST.Get. Refresh in background goroutine with default interval. |
| 14 🔄 | **Bundle format**: single tarball | `manifest.json` + per-shard `<shard>/fst.bin` + `<shard>/ranges.bin` (blob) + `<shard>/versions.dict` (front-coded) + `<shard>/advisories.dict` (front-coded). Sized by **range cardinality + pkg count**, not pair cardinality. **Measured (npm, 2026-05-28)**: 247,147 ranges over 216,411 pkgs, 7,955 unique versions, 219,741 advisories → **6.19 MB serialized / 8.45 MB heap**. Across all 44 OSV ecosystems combined, target is &lt; 100 MB heap (to be measured via `make ram-compare-all`). |
| 15 | **Bootstrap behavior**: fail-fast in `Open()` | Returns error if no artifact found; caller decides fallback (crash, alternative engine, etc.). |
| 16 | **WF2 failure mode**: exit 1, do **not** overwrite artifact | Previous artifact stays valid. WF1 weekly is reset. |
| 17 | **act + Makefile**: a Makefile with `act-*` targets | Targets: `act-check`, `act-install`, `act-build-fst`, `act-delta-fst`, `act-ram-compare`. |
| 18 | **README**: top-down rewrite | Hook → Bench table → Use → Worker → Reproduce. Replaces current bloom-led README. Bloom history moves to footnote or `docs/legacy-bloom.md`. |
| 19 🔄 | **README bench table**: single-shard comparative with `fst_ranges` as the headline row | Tells the "why FST + ranges" story under the workload callers actually care about (100% advisory coverage). Reproduces via `make ram-compare`. |
| 20 🔄 | **Range blob encoding**: per-pkg row `[n_ranges:uvarint][intro_id:uvarint][fix_id:uvarint][kind:u8][adv_id:uvarint]*`; FST value = `(offset:40 \| len:24)` packed uint64 | Version and advisory IDs reference front-coded global dicts (bucket=8). `kind` ∈ {0=fixed-exclusive, 1=last_affected-inclusive, 2=point}. Ranges sorted within each pkg by `(intro_id, fix_id, kind, adv_id)` for byte-identical determinism. 40-bit offset = 1 TiB blob ceiling; 24-bit length = 16 MiB per pkg ceiling. |
| 21 🆕 | **Per-ecosystem version comparator**: tupla canônica fixa, comparada campo-a-campo | npm + Go = SemVer 2.0, 16 bytes/version, parse via `golang.org/x/mod/semver` (zero-alloc) + struct field compare (~5 ns). PyPI = PEP 440, ~24 bytes/version, parse via `aquasecurity/go-pep440-version` no build, custom tuple no hot path. Parse acontece **no build**, comparable bytes guardados em memória. POC ships npm+Go; PyPI/Maven/RubyGems/Debian = phase 2. |

---

## Deferred to implementation session

These are intentionally not over-specified — let the implementation choose
consistent with the locked decisions above:

- **Secondary LSM structure**: bench-driven in Phase 2.1.
- **Exact `manifest.json` schema**: follow existing `filter/snapshot.go` conventions (magic bytes + version + CRC32C trailer).
- **Exact Go signatures**: write per decision #13.
- **Snapshot format version magic bytes**: bump to `"FVFST02"` (format v1 was
  the prior `(pkg, version)` pair layout; v2 is range-aware per decision #20).
- **Goroutine refresh cadence default**: 5 minutes (configurable via Config).
- **Pre-release tie-breaking**: SemVer says `1.0.0-alpha &lt; 1.0.0`. The
  canonical 16-byte tuple from decision #21 must encode pre-release rank so
  this falls out of struct comparison. Specific bit layout deferred to
  Phase 2.5 along with the eval engine.

**No longer deferred** (now required by the range-aware design):

- **Version normalization / canonical comparator**: was "deferred until a real
  mismatch shows up". Is now the hot path. Decision #21 locks the design.

---

## Implementation phases

### Phase 0 — Scaffolding

- [x] Create `internal/fst/` package with empty `engine.go`.
- [x] Add deps to `go.mod`: `github.com/blevesearch/vellum` (already there from bench work).
- [x] Create `cmd/fastvuln-fst/main.go` as the worker entry point.
- [x] Create `examples/fst-consumer/main.go` as the consumer demo (empty stub).
- [x] Create `.github/workflows/build-fst.yml` and `.github/workflows/delta-fst.yml` (empty stubs).

### Phase 1 — README & bench-table foundation

Goal: make sure benchmark numbers cited in README come from running code,
not hand-typed, AND reflect the **range-aware** workload (`fst_ranges`) —
not just enumerated pairs or names.

- [x] Extend `bench/cmd/ramcompare/main.go` with the `fst_ranges` mode that
  builds the FST(pkg) + range blob + version/advisory dicts. **Done in
  commit `ac2cf70`** — measured 247k ranges over 216k pkgs in 8.45 MB
  heap / 6.19 MB serialized on the npm shard.
- [x] `make ram-compare` writes both `bench/RAMCOMPARE.md` and
  `bench/ramcompare-npm.json` including the `fst_ranges` row. **Done.**
- [x] `make ram-compare-subset` for npm+Go+PyPI combined footprint. **Done.**
- [x] Confirm `bench/RAMCOMPARE.md` table can be embedded as-is into the new README via a small script (`scripts/embed-bench-table.sh` extracts the markdown table and substitutes between `<!-- BENCH_TABLE_START -->` / `<!-- BENCH_TABLE_END -->` markers in README).
- [x] Write the top-down README structure (see [Phase 6](#phase-6--docs)).

### Phase 2 — Engine core

#### Phase 2.1 — Bench: secondary LSM structures

**Deliverable:** `bench/cmd/lsmsecondary/main.go` + `bench/LSM-SECONDARY.md`.

Candidates to bench (all keyed on **pkg_name**, value = serialized range list
for that pkg — the same shape the secondary holds in the LSM apply path):

| Mode | Stdlib only? | Notes |
|---|:-:|---|
| `map` | ✅ | `map[string][]byte` (key=pkg, val=serialized range row) |
| `sorted_slice` | ✅ | `[]struct{pkg string; ranges []byte}` + `slices.BinarySearchFunc` |
| `skiplist_diy` | ✅ | Hand-rolled probabilistic skip list (~150 LOC) |
| `art` | ❌ (dep) | `github.com/plar/go-adaptive-radix-tree` |
| `btree` | ❌ (dep) | `github.com/google/btree` |

Sizes to measure: 100, 1 000, 10 000 dirty pkgs (last one is ≈ 5% of npm pkg
count — well above the 2 000-pkg compaction threshold from decision #11, but
useful for upper-bound sanity under burst delta load).

Metrics per (mode, size):
- Insert ns/op (insert N dirty-pkg entries from scratch, each carrying ~3
  ranges as a representative payload)
- Lookup-hit ns/op (exact pkg match → return range bytes)
- Lookup-miss ns/op (random non-existent pkg)
- Ordered iteration total time (extract pkgs sorted — required for compaction
  which feeds vellum, which demands sorted input)
- HeapAlloc with N keys live (subprocess-isolated, KeepAlive pattern from
  `bench/cmd/ramcompare/main.go`)

Output:
- `bench/LSM-SECONDARY.md` — markdown table sorted by HeapAlloc, plus a
  "Headline" section identifying the winner.
- `bench/lsm-secondary.json` — raw JSON.
- New Makefile target: `make lsm-bench`.

**Decision logic** (apply after bench):
- If a stdlib option (`map`, `sorted_slice`, `skiplist_diy`) is within 1.3× the RAM and 1.3× the latency of the best external-dep option → choose the stdlib one (user preference).
- Otherwise → choose whichever is best on the **Pareto frontier of RAM + lookup latency**, weighted equally.

Document the choice in `bench/LSM-SECONDARY.md` with the winning row highlighted.

#### Phase 2.2 — FST engine

`internal/fst/engine.go`:

```go
package fst

type Engine struct {
    // per shard:
    //   - base FST (vellum), keys = pkg names, values = (offset:40|len:24)
    //   - ranges blob ([]byte), addressed by FST value
    //   - versions dict (front-coded), addressed by uvarint ID
    //   - advisories dict (front-coded), addressed by uvarint ID
    //   - secondary (chosen in 2.1): map[pkg]→serialized range row
    // RCU pointer for hot-swap during compaction
    // refresh goroutine + cancel
}

type Config struct {
    Repo            string        // "NSXBet/fastvuln"
    ArtifactName    string        // "fastvuln-fst-bundle"
    Token           string        // GH token (for downloading the artifact)
    Shards          []string      // ["npm"]
    RefreshInterval time.Duration // default 5m
}

// Open downloads the artifact from GHA, unpacks the tarball, mmaps each shard's
// FST + ranges blob + dicts, and starts a background refresh goroutine.
// Returns error if artifact cannot be fetched.
func OpenFromGitHubArtifact(ctx context.Context, cfg Config) (*Engine, error)

// IsKnownVulnerable returns true iff the queried version falls inside any
// vulnerable range recorded for (shard, pkg). Zero false positives;
// deterministic given a fixed bundle. Uses the per-ecosystem comparator
// from decision #21.
func (e *Engine) IsKnownVulnerable(shard, pkg, version string) bool

func (e *Engine) Close() error
```

**Internal lookup pipeline** (per query):
```
// 1. Resolve pkg → range row
secondaryRow := secondary[pkg]            // mutable LSM layer
fstVal, ok := fst.Get(pkg)                 // immutable base layer
if !ok and secondaryRow == nil → return false

// 2. Parse queried version via per-ecosystem comparator (decision #21)
qv := parseVersion(shard, version)
if qv == invalid → return false  // never panic on user input

// 3. Walk ranges in the secondary row first (newer wins), then the base row.
//    Each row encodes [n_ranges:uvarint] then n × [intro_id:uvarint, fix_id:uvarint, kind:u8, adv_id:uvarint].
//    Lookup is a linear scan (sorted array recommendation from research) —
//    per-pkg `k` is typically &lt; 20.
for each (intro_id, fix_id, kind, adv_id) in row:
    intro := versions[intro_id]            // "" = unbounded below (treat as 0)
    fixed := versions[fix_id]              // "" = unbounded above (treat as ∞)
    if rangeContains(qv, intro, fixed, kind) → return true

return false
```

**Refresh loop:**
```
every cfg.RefreshInterval:
  HEAD artifact ETag
  if changed:
    download new artifact
    parse, replace engine state via RCU pointer swap
    log "snapshot updated"
```

#### Phase 2.3 — Worker mutator (used by WF1 and WF2)

`cmd/fastvuln-fst/main.go`:

```
fastvuln-fst build-full --ecosystems=npm --out=bundle.tar.gz
  - Download <ecosystem>/all.zip per shard
  - Walk every advisory; for each affected[] matching the shard:
      - Extract ranges via events[] (introduced/fixed/last_affected) and
        point versions from versions[]. Same logic as
        bench/cmd/ramcompare/main.go:extractRanges() in commit ac2cf70 —
        port that helper to internal/fst/builder.go.
      - For OSV "Ubuntu:22.04" style compound ecosystems, fold into the
        parent shard.
  - Build version dict (sorted unique versions referenced by intro/fixed),
    front-coded with bucket=8. Assign uvarint IDs starting at 1 (0 reserved
    for "unbounded/none").
  - Build advisory dict (sorted unique advisory IDs), front-coded.
  - Group ranges by pkg; sort within each pkg by (intro_id, fix_id, kind,
    adv_id) for deterministic byte output.
  - Concatenate per-pkg payloads into ranges.bin; record (offset, len) per pkg.
  - Build vellum FST: keys = sorted unique pkg names, value = (offset:40 | len:24).
  - Write tarball with manifest + fst.bin + ranges.bin + versions.dict + advisories.dict.

fastvuln-fst apply-delta --ecosystems=npm --in=bundle.tar.gz --out=new-bundle.tar.gz
  - Unpack bundle
  - Fetch modified_id.csv
  - Diff vs cursor in manifest
  - Fetch changed advisories (only those after cursor)
  - For each touched pkg:
      - Re-extract ALL ranges for that pkg from the current OSV state (not
        just the delta's contribution) — simpler than diffing range sets.
      - Serialize the full range row using IDs from the bundle's dicts. If
        an intro/fixed/advisory string is new (not in dict), assign it a
        new ID; track these as "dict additions" for compaction time.
      - Insert into secondary (using the chosen LSM struct): key=pkg,
        value=serialized range row + dict additions.
  - If secondary.DirtyPkgs() > threshold (decision #11) → compact:
      - Merge base + secondary into new FST + ranges.bin
      - Rebuild dicts including the accumulated additions
      - Clear secondary
  - Write new tarball with updated cursor
```

#### Phase 2.4 — Bundle (de)serialization

`internal/fst/bundle.go`:
- `manifest.json` schema:
  ```json
  {
    "format_version": 2,
    "built_at": "2026-05-28T05:00:00Z",
    "cursor": "2026-05-28T04:30:00Z",
    "shards": ["npm"],
    "shard_meta": {
      "npm": {
        "advisory_count": 219741,
        "advisories_with_ranges": 219741,
        "coverage_pct": 100.0,
        "range_count": 247147,
        "pkg_count": 216411,
        "unique_versions": 7955,
        "fst_sha256": "...",
        "fst_size_bytes": 1234567,
        "ranges_blob_sha256": "...",
        "ranges_blob_size_bytes": 4567890,
        "secondary_dirty_pkgs": 47
      }
    }
  }
  ```
- Per-shard layout inside the tarball:
  - `<shard>/fst.bin` — vellum bytes; keys = pkg names; value = `(offset:40 | len:24)` packed uint64
  - `<shard>/ranges.bin` — concatenated per-pkg range rows (see decision #20)
  - `<shard>/versions.dict` — front-coded version table; uvarint IDs (1-based; 0 reserved)
  - `<shard>/advisories.dict` — front-coded advisory ID table; uvarint IDs (0-based)
  - `<shard>/secondary.bin` — pending deltas not yet compacted (map[pkg]→range row + dict additions)
- Verify `fst_sha256` and `ranges_blob_sha256` on load; reject if mismatch.
- Format magic bytes bumped to `"FVFST02"` — engines that ship reading v1 must
  refuse v2 with a clear error pointing at this plan.

#### Phase 2.5 — Per-ecosystem version comparator

`internal/fst/version.go` (new file).

Locks the design from decision #21 into a single dispatch point so the
builder and the lookup path go through identical canonicalization.

```go
// CanonicalVersion is the comparable representation of a version string for
// a given OSV ecosystem. Implementations are value types so equality and
// ordering are pure byte/field compares — no allocations on the hot path.
type CanonicalVersion interface {
    // Less reports whether v is strictly less than o. Both must be of the
    // same concrete type (same ecosystem).
    Less(o CanonicalVersion) bool
    Equal(o CanonicalVersion) bool
}

// ParseVersion canonicalizes `raw` for the given shard. Returns ok=false
// for unparseable input — the lookup treats that as "not vulnerable" rather
// than panicking, matching the conservative-by-omission stance of the rest
// of the engine.
func ParseVersion(shard, raw string) (cv CanonicalVersion, ok bool)
```

POC ships:
- `semverVersion` — 16-byte struct `{major, minor, patch uint32; preRank, preIdx uint16}` for npm and Go. Pre-release identifiers tail-encoded into a sidecar pool when present (rare). Parser wraps `golang.org/x/mod/semver`.

Phase 2 ships (deferred until shards beyond npm/Go are enabled):
- `pep440Version` for PyPI (release+epoch+pre/post/dev tuple)
- `mavenVersion` for Maven
- `gemVersion` for RubyGems
- `debVersion` for Debian/Ubuntu (dpkg EVR)

`rangeContains(qv, intro, fixed, kind)` (in `engine.go`):
- `intro == ""` → no lower bound
- `fixed == ""` and `kind != 2` → no upper bound (advisory has no fix yet)
- `kind == 0` → fixed exclusive: vulnerable iff `intro <= qv && qv < fixed`
- `kind == 1` → last_affected inclusive: vulnerable iff `intro <= qv && qv <= fixed`
- `kind == 2` → point match: vulnerable iff `qv == intro` (which equals `fixed` for point rows)

### Phase 3 — Worker (GitHub Actions)

#### Phase 3.1 — WF1 (`.github/workflows/build-fst.yml`)

```yaml
name: build-fst-full
on:
  workflow_dispatch:
    inputs:
      ecosystems:
        default: npm
  schedule:
    - cron: "0 3 * * 0"  # Sunday 03:00 UTC

permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: jdx/mise-action@v2
      - run: make bootstrap
      - run: |
          go run ./cmd/fastvuln-fst build-full \
            --ecosystems=${{ inputs.ecosystems || 'npm' }} \
            --out=bundle.tar.gz
      - uses: actions/upload-artifact@v4
        with:
          name: fastvuln-fst-bundle
          path: bundle.tar.gz
          retention-days: 30
```

#### Phase 3.2 — WF2 (`.github/workflows/delta-fst.yml`)

```yaml
name: build-fst-delta
on:
  workflow_dispatch:
    inputs:
      ecosystems:
        default: npm
  schedule:
    - cron: "0 * * * *"  # hourly

permissions:
  contents: read
  actions: read  # to download artifacts from previous runs

jobs:
  delta:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: jdx/mise-action@v2
      - run: make bootstrap
      - name: Download latest bundle
        uses: dawidd6/action-download-artifact@v6
        with:
          workflow: build-fst-full.yml,build-fst-delta.yml  # try both
          name: fastvuln-fst-bundle
          path: ./inbound
      - run: |
          go run ./cmd/fastvuln-fst apply-delta \
            --ecosystems=${{ inputs.ecosystems || 'npm' }} \
            --in=./inbound/bundle.tar.gz \
            --out=bundle.tar.gz
      - uses: actions/upload-artifact@v4
        with:
          name: fastvuln-fst-bundle
          path: bundle.tar.gz
          retention-days: 30
```

**Note:** WF2 fails the run if any step errors (`set -e` default). Previous
artifact remains. No partial-write semantics.

#### Phase 3.3 — Makefile `act` targets

Mirror the admin pattern. Add to `Makefile`:

```makefile
.PHONY: act-check
act-check:
	@command -v act >/dev/null || { echo "act not installed (brew install act)"; exit 1; }

.PHONY: act-install
act-install:
	brew install act

.PHONY: act-build-fst
act-build-fst: act-check ## Run WF1 locally via act
	act workflow_dispatch \
		-W .github/workflows/build-fst.yml \
		-P ubuntu-latest=catthehacker/ubuntu:act-latest

.PHONY: act-delta-fst
act-delta-fst: act-check ## Run WF2 locally via act
	act workflow_dispatch \
		-W .github/workflows/delta-fst.yml \
		-P ubuntu-latest=catthehacker/ubuntu:act-latest

.PHONY: act-ram-compare
act-ram-compare: act-check ## Run the ram-compare workflow locally
	act workflow_dispatch \
		-W .github/workflows/ram-compare.yml \
		-P ubuntu-latest=catthehacker/ubuntu:act-latest
```

### Phase 4 — Library API & consumer example

#### Phase 4.1 — `internal/fst/` public surface

Already defined in Phase 2.2.

#### Phase 4.2 — Consumer example

`examples/fst-consumer/main.go`:

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"

    "github.com/NSXBet/fastvuln/internal/fst"
)

func main() {
    engine, err := fst.OpenFromGitHubArtifact(context.Background(), fst.Config{
        Repo:         "NSXBet/fastvuln",
        ArtifactName: "fastvuln-fst-bundle",
        Token:        os.Getenv("GITHUB_TOKEN"),
        Shards:       []string{"npm"},
    })
    if err != nil {
        log.Fatalf("open: %v", err)
    }
    defer engine.Close()

    cases := []struct {
        pkg, version string
    }{
        {"lodash", "4.17.20"},      // known-vulnerable in OSV
        {"lodash", "4.17.21"},      // patched version — should be false
        {"definitely-not-a-real-pkg-xyz123", "1.0.0"},
    }
    for _, c := range cases {
        vuln := engine.IsKnownVulnerable("npm", c.pkg, c.version)
        fmt.Printf("%-40s @ %-12s vulnerable=%v\n", c.pkg, c.version, vuln)
    }
}
```

Add a Makefile target:
```makefile
.PHONY: run-fst-consumer
run-fst-consumer:
	GITHUB_TOKEN=$$(gh auth token) go run ./examples/fst-consumer
```

### Phase 5 — Tests

#### 5.1 — Property test (correctness)

`internal/fst/engine_property_test.go`:

```
Given: N synthetic advisories, each = (pkg, range = [intro, fixed), advisoryID)
       drawn from a mix of:
         - Point ranges (intro == fixed): the easy case.
         - Open-ended ranges (fixed == ""): "no fix yet" advisories.
         - Bounded ranges with a midpoint: e.g. [1.0.0, 2.0.0), test 1.5.0.
         - last_affected inclusive: kind=1, test the boundary.
         - Pre-release ordering: 1.0.0-alpha < 1.0.0 < 1.0.1-beta < 1.0.1
Build FST + ranges blob from the synthetic input.

For each advisory:
  - Pick a version INSIDE the range (midpoint or the only point). Assert
    IsKnownVulnerable("npm", pkg, inside) == true.
  - Pick a version JUST OUTSIDE the range (>= fixed for kind=0, > fixed for
    kind=1, != point for kind=2). Assert == false.

For 1000 random (pkg, version) where pkg is NOT in any advisory: assert false.

For each pkg with at least one range:
  - Assert that a version OUTSIDE all of its ranges returns false. This is
    the load-bearing assertion for the range-aware engine — without it, the
    code could degenerate to "pkg has any advisory ⇒ true" and the rest of
    the test would still pass.
```

Pre-release boundary cases are explicit assertions, not random samples,
because SemVer's `1.0.0-alpha < 1.0.0` rule is easy to get wrong and the
synthetic generator might never hit it.

Run as part of `make test`.

#### 5.2 — Delta round-trip test

`internal/fst/delta_test.go`:

```
Given: base set of N advisories, delta set of M new advisories
       (mix of: new pkgs entirely, new ranges for existing pkgs, replacement
        ranges for existing pkgs).
A := build bundle from (N ∪ M) from scratch
B := build bundle from N, apply M as deltas via secondary, compact
Assert: A.Shards() == B.Shards()
        Manifest range_count and pkg_count match.
        For 10_000 random (pkg, version) probes covering both vulnerable
        and non-vulnerable cases:
            A.IsKnownVulnerable(...) == B.IsKnownVulnerable(...)
        Bytes of A's fst.bin and ranges.bin equal B's after compaction
        (proves determinism).
```

This proves the LSM apply path produces equivalent state to a clean rebuild,
that adding a new range to an existing pkg via delta works the same as a
full rebuild, and that determinism is preserved end-to-end.

#### 5.3 — `act` integration smoke test

`scripts/test-act-build-fst.sh`:
1. `make act-build-fst`
2. Find the bundle.tar.gz produced
3. Unpack, verify `manifest.json` exists, `npm/fst.bin` and `npm/ranges.bin`
   are non-empty, `range_count >= advisories_with_ranges` (sanity: range
   extraction happened), `coverage_pct >= 99.0` (sanity: we're indexing
   ~all advisories, not just enumerated ones).
4. Run `examples/fst-consumer` against it (offline path: read bundle from
   local path) and check that:
   - A known-vulnerable enumerated `(pkg, version)` returns true.
   - Its patched sibling (just above the `fixed` boundary) returns false.
   - A version that is **inside a range-only advisory's range** returns
     true (this is the assertion that proves the new design — would have
     returned false on the prior `(pkg, version)` plan).

### Phase 6 — Docs

#### 6.1 — README rewrite

New top-level `README.md` structure:

```markdown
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

See [bench/DESIGN.md](bench/DESIGN.md) for the design rationale, [bench/DEPLOY.md](bench/DEPLOY.md) for the deployment model, and [bench/FST-POC-PLAN.md](bench/FST-POC-PLAN.md) (this file's source) for the implementation contract.

## Legacy bloom-based engine

The original bloom-filter engine is preserved at `filter/`. It answered the
name-only question; the FST engine answers the `(name, version)` question and
is the recommended default for new deployments. See [docs/legacy-bloom.md](docs/legacy-bloom.md) for migration notes.
```

#### 6.2 — Move bloom-era README content

- Current `README.md` content (bloom-focused) → `docs/legacy-bloom.md`.
- Update internal links in `HANDOFF.md`, `PLAN.md`, etc., to point to the new locations.

#### 6.3 — Bench table embedding

`scripts/embed-bench-table.sh`:
```bash
#!/usr/bin/env bash
# Replace the BENCH_TABLE_START..BENCH_TABLE_END block in README.md
# with the table from bench/RAMCOMPARE.md.
set -euo pipefail
table=$(awk '/^\| Mode/,/^$/' bench/RAMCOMPARE.md)
# Use perl for cross-platform in-place edit
perl -i -pe "BEGIN{undef $/;} s|<!-- BENCH_TABLE_START -->.*?<!-- BENCH_TABLE_END -->|<!-- BENCH_TABLE_START -->\n$table\n<!-- BENCH_TABLE_END -->|s" README.md
```

Add Makefile target:
```makefile
.PHONY: readme-bench-table
readme-bench-table: ram-compare
	bash scripts/embed-bench-table.sh
```

---

## Acceptance criteria

The POC is **done** when **all four** of these pass:

1. **WF1 builds + uploads artifact.** `make act-build-fst` runs end-to-end locally, producing a `bundle.tar.gz` with valid `manifest.json` (`format_version: 2`, `range_count >= advisories_with_ranges`, `coverage_pct >= 99.0`) plus non-empty `npm/fst.bin` and `npm/ranges.bin`. Same target succeeds when triggered via `gh workflow run build-fst.yml`.

2. **WF2 applies delta + uploads new artifact.** `make act-delta-fst` runs locally, downloads the previous bundle, applies `modified_id.csv` deltas (re-extracting ranges for touched pkgs), writes a new bundle with an updated cursor and an updated `secondary_dirty_pkgs` count in the manifest. Same in GHA via `gh workflow run`.

3. **Lib consumer example + bench reproduce.**
   - `make run-fst-consumer` downloads the artifact via `gh` API and prints, at minimum:
     - one `(pkg, version) → vulnerable=true` for a version inside a range-only advisory (proves range eval works, not just exact match),
     - one `(pkg, version) → vulnerable=false` for the patched sibling (just above `fixed`),
     - one `(pkg, version) → vulnerable=false` for an unknown package.
   - `make ram-compare` produces a `bench/RAMCOMPARE.md` whose `fst_ranges` row matches what's embedded in `README.md` (via `make readme-bench-table`).

4. **Correctness tests pass.**
   - `make test` includes the property test (Phase 5.1, with the range-boundary and pre-release assertions) and round-trip delta test (Phase 5.2, with the byte-identity assertion on fst.bin and ranges.bin). Both pass.
   - `bash scripts/test-act-build-fst.sh` exits 0.

---

## File map

### Created
```
internal/fst/
  engine.go              # the public Engine + Config + lookup pipeline (range eval)
  bundle.go              # tarball pack/unpack, manifest schema (format v2)
  builder.go             # FST + ranges.bin construction from advisories
  key.go                 # pkg-name handling helper (single source of truth)
  version.go             # ParseVersion + CanonicalVersion (per-ecosystem comparator)
  ranges.go              # range row encoding/decoding + rangeContains() eval
  delta.go               # apply-delta logic, secondary update, compaction
  engine_test.go         # unit tests
  engine_property_test.go
  delta_test.go
  version_test.go        # semver / pre-release / boundary cases

cmd/fastvuln-fst/
  main.go                # build-full + apply-delta subcommands

examples/fst-consumer/
  main.go                # consumer demo

bench/cmd/lsmsecondary/
  main.go                # secondary structure bench (Phase 2.1)

bench/
  LSM-SECONDARY.md       # bench results
  lsm-secondary.json     # raw bench data
  FST-POC-PLAN.md        # this file

scripts/
  embed-bench-table.sh
  test-act-build-fst.sh

docs/
  legacy-bloom.md        # old README content

.github/workflows/
  build-fst.yml          # WF1
  delta-fst.yml          # WF2
```

### Modified
```
README.md                # full rewrite per Phase 6.1
Makefile                 # add act-*, lsm-bench, readme-bench-table, run-fst-consumer
go.mod / go.sum          # add chosen secondary lib if non-stdlib + bench libs
bench/cmd/ramcompare/    # extend to drive (pkg, version) workload
```

### Untouched
```
filter/                  # bloom engine — left alone
store/                   # SnapshotStore — left alone
osvfetch/                # OSV HTTP fetcher — left alone
internal/pkg/manager/    # bloom manager — left alone
examples/osv-proxy/      # bloom-based proxy — left alone
cmd/fastvuln/            # bloom CLI — left alone
```

---

## Reference docs

- [`bench/DESIGN.md`](DESIGN.md) — design rationale for the FST + LSM choice.
- [`bench/DEPLOY.md`](DEPLOY.md) — broader deployment model (orc / snapshot store / refresh).
- [`bench/RAMCOMPARE.md`](RAMCOMPARE.md) — single-shard bench (npm, `(pkg, version)` workload).
- [`bench/RAMCOMPARE-ALL.md`](RAMCOMPARE-ALL.md) — all 44 OSV ecosystems combined.
- [`filter/snapshot.go`](../filter/snapshot.go) — existing magic-bytes + CRC32C convention to follow.
- [`filter/filter.go`](../filter/filter.go) — existing `atomic.Pointer` RCU swap pattern to reuse.

---

## Out of scope (explicit non-goals)

- ~~**Range-only advisories without an enumerated `versions[]` list.**~~
  **No longer out of scope** as of this revision. Resolved by indexing the
  symbolic ranges directly (decision #20) and evaluating them at lookup time
  via the per-ecosystem comparator (decision #21). No registry version
  snapshot required.
- **Ecosystems beyond npm and Go in the POC.** The range engine is generic
  but each shard needs its own canonical version comparator (decision #21).
  npm + Go (both SemVer) ship in the POC; PyPI / Maven / RubyGems / Debian
  are phase 2 work — the engine refuses to load those shards until their
  comparator is wired in.
- **Library auto-poll mode** (lib hits OSV directly without worker). Phase 2 — current POC is worker-mode only.
- **Public CDN distribution via GH Releases.** User chose GHA artifacts. Releases path can be added later.
- **Replacing bloom in the existing public API surface.** New subpackage, parallel path.
- **Sigstore signing / cosign / supply-chain hardening.** Future work.
- **Multi-tenant snapshot stores.** Future work.
- **Tombstone handling for retracted advisories.** WF1 weekly reset covers this implicitly.
- **Range queries (`AllVulnerableRangesOf(pkg)`).** The FST(pkg) → blob layout
  makes this a single `fst.Get(pkg)` away, but the POC ships only the boolean
  `IsKnownVulnerable` contract. Reverse lookups (advisory → pkgs) likewise
  deferred — would need a separate inverted index keyed on advisory_id.
- **Binary Fuse8 prefilter in front of the FST.** The 5-agent research
  recommended this for ~5-6× faster miss path (99% of queries). It's a
  ~100 KB / 30 ms cost per shard and is purely additive — defer until the
  basic engine is shipping and a real workload shows the FST.Get is the
  bottleneck.
