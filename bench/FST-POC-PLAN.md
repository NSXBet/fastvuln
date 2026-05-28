# FST POC — Implementation Plan

> **Status:** plan locked. This document is the contract for a new Claude
> session that **only implements** what's described here. No re-grilling.
> Decisions were made via `/grill-me` interactive session; rationale captured
> per-section.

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

— deterministic, zero false positives, ~sub-µs lookup. RAM is the sum across
shards (single-shard npm target: low single-digit MB).

**The key claim that drives every decision below:** what callers actually need
is `(shard, package, version) → vulnerable?`. The bloom-based predecessor
answered only `(shard, package) → maybe`, which forced callers to do their own
version intersection. The FST encodes the full `(package, version)` pair so the
answer is final.

---

## Decisions locked (do NOT re-grill)

| # | Decision | Rationale |
|---|---|---|
| 1 | **POC location**: new subpackage `internal/fst/` | Coexists with bloom. Smaller blast radius, ship faster, deprecate bloom later if FST proves itself. |
| 2 | **FST content**: `(pkg_name, version)` composite keys | This is the question callers actually ask. Composite key `pkg\x00version` keeps all versions of a package contiguous in FST order, preserves deterministic answers, and removes the need for a separate version-range layer at lookup time. |
| 3 | **Source of `(pkg, version)` pairs**: OSV `affected[].versions[]` explicit list | OSV ships an enumerated `versions` array per advisory for some ecosystems. The worker materializes those into discrete FST keys. Range-only advisories with no enumerated list → recorded in `manifest.json` `skipped_ranges` and counted; resolving them against a registry version index is phase 2. **Measured coverage (npm, 2026-05-28)**: only 17,128 of 221,711 OSV-npm `affected[]` entries (7.7%) ship an enumerated `versions[]`; the other 204,583 (92.3%) are range-only and out of POC scope. The POC's lookup contract is therefore "exact match against an enumerated OSV version" — callers must understand this is partial coverage until phase 2. |
| 4 | **Delta apply**: **LSM** — vellum FST (immutable base) + secondary (mutable) | User requirement: "atualização incremental sem rebuild a cada tick". Same composite keys flow through the secondary. |
| 5 | **Secondary structure**: TBD via dedicated benchmark | See [Phase 2.1](#phase-21-bench-secondary-lsm-structures). User explicitly asked for empirical decision, not handwaved. Bench operates on the same composite-key workload. |
| 6 | **Storage**: GitHub Actions artifacts (both state AND public dump) | User chose "Tudo em GHA artifact" knowingly of the GH-token / 90-day-retention tradeoffs. |
| 7 | **Repo**: same repo (`NSXBet/fastvuln`) | Less repo overhead. Artifacts attached to runs in the same repo. |
| 8 | **Ecosystems**: configurable input on workflow, default `npm` | Generic worker, focused POC default. |
| 9 | **Mode**: worker mode only (lib consumes pre-built bundle) | Avoids OSV bandwidth bottleneck (~100 GB/3 months/pod in lib-mode). Lib-mode auto-poll = phase 2. |
| 10 | **Cron**: WF1 weekly (`0 3 * * 0`) + manual; WF2 hourly (`0 * * * *`) | WF1 = full reset/safety net. WF2 = near-real-time delta. |
| 11 | **Compaction trigger**: threshold-based, default 10 000 keys in secondary | Composite keys are denser than name-only (multiple versions per pkg) so threshold is raised vs. name-only design. Configurable via flag. |
| 12 | **Tombstones**: ignore in POC | OSV rarely removes advisories. WF1 weekly reset handles state drift. |
| 13 | **API surface**: minimal — 3 functions | `OpenFromGitHubArtifact(ctx, Config)`, `engine.IsKnownVulnerable(shard, pkg, version) bool`, `engine.Close()`. Refresh in background goroutine with default interval. |
| 14 | **Bundle format**: single tarball | `manifest.json` + per-shard `<shard>/fst.bin` + per-shard `<shard>/advisories.{pb,json.gz}`. Sized by `(pkg, version)` cardinality. **Measured (npm, 2026-05-28)**: 34,539 unique pairs → 0.38 MB FST serialized / 0.76 MB heap. Far smaller than initially estimated because 92.3% of OSV-npm advisories are range-only and therefore skipped (see decision #3). |
| 15 | **Bootstrap behavior**: fail-fast in `Open()` | Returns error if no artifact found; caller decides fallback (crash, alternative engine, etc.). |
| 16 | **WF2 failure mode**: exit 1, do **not** overwrite artifact | Previous artifact stays valid. WF1 weekly is reset. |
| 17 | **act + Makefile**: a Makefile with `act-*` targets | Targets: `act-check`, `act-install`, `act-build-fst`, `act-delta-fst`, `act-ram-compare`. |
| 18 | **README**: top-down rewrite | Hook → Bench table → Use → Worker → Reproduce. Replaces current bloom-led README. Bloom history moves to footnote or `docs/legacy-bloom.md`. |
| 19 | **README bench table**: single-shard comparative on `(pkg, version)` workload | Tells the "why FST" story under the actual workload callers care about. Reproduces via `make ram-compare`. |
| 20 | **Composite-key encoding**: `pkg + 0x00 + version` (NUL separator) | NUL byte never appears in valid package names or SemVer versions across OSV ecosystems. Sorts versions contiguously per package, enabling future range iteration without schema change. |

---

## Deferred to implementation session

These are intentionally not over-specified — let the implementation choose
consistent with the locked decisions above:

- **Secondary LSM structure**: bench-driven in Phase 2.1.
- **Exact `manifest.json` schema**: follow existing `filter/snapshot.go` conventions (magic bytes + version + CRC32C trailer).
- **Exact Go signatures**: write per decision #13.
- **Snapshot format version magic bytes**: use `"FVFST01"` or similar 8-byte magic.
- **Goroutine refresh cadence default**: 5 minutes (configurable via Config).
- **Version normalization**: SemVer-ish normalization (strip leading `v`, lowercase) is **out** of POC — feed OSV `versions[]` strings as-is. If normalization is needed, it must happen identically on builder and lookup side; deferred until a real mismatch shows up.

---

## Implementation phases

### Phase 0 — Scaffolding

- [ ] Create `internal/fst/` package with empty `engine.go`.
- [ ] Add deps to `go.mod`: `github.com/blevesearch/vellum` (already there from bench work).
- [ ] Create `cmd/fastvuln-fst/main.go` as the worker entry point.
- [ ] Create `examples/fst-consumer/main.go` as the consumer demo (empty stub).
- [ ] Create `.github/workflows/build-fst.yml` and `.github/workflows/delta-fst.yml` (empty stubs).

### Phase 1 — README & bench-table foundation

Goal: make sure benchmark numbers cited in README come from running code,
not hand-typed, AND reflect the `(pkg, version)` workload — not just names.

- [ ] Update `bench/cmd/ramcompare/main.go` (or add a new mode) to load
  `(pkg, version)` pairs from OSV `affected[].versions[]` and feed those as
  the key universe for every backend (bloom / FST / sorted slice / map / raw JSON).
- [ ] Add `make ram-compare` to a verifiable target that writes both `bench/RAMCOMPARE.md` and `bench/ramcompare-npm.json` reflecting the composite-key workload.
- [ ] Confirm `bench/RAMCOMPARE.md` table can be embedded as-is into the new README via a small script (`scripts/embed-bench-table.sh` extracts the markdown table and substitutes between `<!-- BENCH_TABLE_START -->` / `<!-- BENCH_TABLE_END -->` markers in README).
- [ ] Write the top-down README structure (see [Phase 6](#phase-6--docs)).

### Phase 2 — Engine core

#### Phase 2.1 — Bench: secondary LSM structures

**Deliverable:** `bench/cmd/lsmsecondary/main.go` + `bench/LSM-SECONDARY.md`.

Candidates to bench (all measured on real npm `(pkg, version)` composite keys
sampled from `$BENCH_CACHE/npm/extracted/`, encoded as `pkg\x00version`):

| Mode | Stdlib only? | Notes |
|---|:-:|---|
| `map` | ✅ | `map[string]struct{}` + sort at compaction |
| `sorted_slice` | ✅ | `[]string` sorted + `slices.BinarySearch` + insert via shift |
| `skiplist_diy` | ✅ | Hand-rolled probabilistic skip list (~150 LOC) |
| `art` | ❌ (dep) | `github.com/plar/go-adaptive-radix-tree` |
| `btree` | ❌ (dep) | `github.com/google/btree` |

Sizes to measure: 100, 1 000, 10 000, 100 000 composite keys (last one for
upper-bound sanity — represents a worst-case version-heavy ecosystem under
heavy delta load).

Metrics per (mode, size):
- Insert ns/op (insert N composite keys from scratch)
- Lookup-hit ns/op (exact `pkg\x00version` match)
- Lookup-miss ns/op (random non-existent composite key)
- Ordered iteration total time (extract all keys sorted — should yield
  versions contiguous per package)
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
    // base FST per shard (vellum), keys = pkg + 0x00 + version
    // secondary (chosen in 2.1) per shard, same key shape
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
// FST, and starts a background refresh goroutine. Returns error if artifact
// cannot be fetched.
func OpenFromGitHubArtifact(ctx context.Context, cfg Config) (*Engine, error)

// IsKnownVulnerable returns true iff the exact (pkg, version) pair is in the
// deterministic vuln set for `shard`. Zero false positives.
func (e *Engine) IsKnownVulnerable(shard, pkg, version string) bool

func (e *Engine) Close() error
```

**Composite key construction** (single helper, used by both builder and lookup —
identical bytes on both sides is mandatory):

```go
func compositeKey(pkg, version string) []byte {
    b := make([]byte, 0, len(pkg)+1+len(version))
    b = append(b, pkg...)
    b = append(b, 0x00)
    b = append(b, version...)
    return b
}
```

**Internal lookup pipeline** (per query):
```
key := compositeKey(pkg, version)
secondary[key] ? → true
fst.Get(key) ? → true
else → false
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
  - For each advisory, for each affected[]:
      - pkg := affected[].package.name
      - For each v in affected[].versions[]:
          emit compositeKey(pkg, v)
      - If affected[].versions is empty but ranges are present:
          increment manifest.skipped_ranges counter, log advisory ID
  - Sort+dedupe composite keys (vellum requires sorted input)
  - Build FST + advisories cache
  - Write tarball

fastvuln-fst apply-delta --ecosystems=npm --in=bundle.tar.gz --out=new-bundle.tar.gz
  - Unpack bundle
  - Fetch modified_id.csv
  - Diff vs cursor in manifest
  - Fetch changed advisories (only those after cursor)
  - For each changed advisory, expand to (pkg, version) composite keys
    (same logic as build-full)
  - Insert into secondary (using the chosen LSM struct)
  - If secondary.Size() > threshold → compact (merge base + secondary into new FST, clear secondary)
  - Write new tarball with updated cursor
```

#### Phase 2.4 — Bundle (de)serialization

`internal/fst/bundle.go`:
- `manifest.json` schema:
  ```json
  {
    "format_version": 1,
    "built_at": "2026-05-28T05:00:00Z",
    "cursor": "2026-05-28T04:30:00Z",
    "shards": ["npm"],
    "shard_meta": {
      "npm": {
        "advisory_count": 219720,
        "pkg_version_pairs": 1842331,
        "skipped_ranges": 142,
        "fst_sha256": "...",
        "fst_size_bytes": 12582912,
        "secondary_entries": 47
      }
    }
  }
  ```
- Per-shard layout inside the tarball:
  - `<shard>/fst.bin` — vellum bytes, keys are `pkg\x00version`
  - `<shard>/advisories.json.gz` — gzipped JSON map `{advisory_id: [{pkg, version}, ...]}`
  - `<shard>/secondary.json` — pending deltas not yet compacted (small)
- Verify `fst_sha256` on load; reject if mismatch.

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
Given: N random (pkg, version) pairs (sampled from real npm OSV data +
       synthetic versions)
Build FST from N composite keys
For every (pkg, version) in N: assert IsKnownVulnerable("npm", pkg, version) == true
For 1000 random (pkg, version) NOT in N: assert == false
For each pkg in N: assert at least one NON-listed version of that pkg returns
                   false (proves the engine distinguishes versions, not just
                   package names)
```

The third assertion is the load-bearing test for decision #2 — without it the
engine could collapse to name-only behavior and the test would still pass.

Run as part of `make test`.

#### 5.2 — Delta round-trip test

`internal/fst/delta_test.go`:

```
Given: base set of N (pkg, version) pairs, delta set of M new pairs
       (mix of new packages AND new versions of existing packages)
A := build FST from (N ∪ M) from scratch
B := build FST from N, apply M as deltas via secondary, compact
Assert: A.Shards() == B.Shards()
        For every (pkg, version) in (N ∪ M):
            A.IsKnownVulnerable(...) == B.IsKnownVulnerable(...) == true
        For every (pkg, version) NOT in (N ∪ M):
            A.IsKnownVulnerable(...) == B.IsKnownVulnerable(...) == false
```

This proves the LSM apply path produces equivalent state to a clean rebuild,
and that adding a new version to an existing package via delta works the same
as a full rebuild.

#### 5.3 — `act` integration smoke test

`scripts/test-act-build-fst.sh`:
1. `make act-build-fst`
2. Find the bundle.tar.gz produced
3. Unpack, verify `manifest.json` exists, `npm/fst.bin` is non-empty,
   `pkg_version_pairs > advisory_count` (sanity: expansion happened)
4. Run `examples/fst-consumer` against it (offline path: read bundle from local path) and check that a known-vulnerable `(pkg, version)` returns true and its patched sibling returns false.

### Phase 6 — Docs

#### 6.1 — README rewrite

New top-level `README.md` structure:

```markdown
# fastvuln

Deterministic `(package, version) → vulnerable?` lookup, served from a few MB of RAM.

## Why

Bloom filters answer "is this package name in any advisory?" — but callers
actually need to know whether the **specific version** they're about to install
is affected. fastvuln-FST encodes `(package, version)` pairs directly, so the
answer is final: no false positives, no separate range-resolution step.

## Benchmarks

<!-- BENCH_TABLE_START -->
| Mode | (pkg,version) keys | HeapAlloc | Serialized | Deterministic? |
|---|---:|---:|---:|:-:|
| bloom (probabilistic) | 34,539 | 0.32 MB | 0.06 MB | no (0.1% FP) |
| **FST (vellum)** | 34,539 | **0.76 MB** | **0.38 MB** | **yes** |
| front-coded | 34,539 | 0.78 MB | 0.48 MB | yes |
| blob+offsets | 34,539 | 1.39 MB | 0.99 MB | yes |
| sorted slice | 34,539 | 1.80 MB | — | yes |
| map[string] | 34,539 | 2.93 MB | — | yes |
| raw JSON (all records) | 219,742 | 356.92 MB | — | yes |
<!-- BENCH_TABLE_END -->

> Numbers are measured on npm @ 2026-05-28. `make ram-compare` regenerates this table
> against current OSV data and the script in Phase 6.3 substitutes it in.
> Coverage: only OSV `affected[]` entries with an enumerated `versions[]` are
> materialized (17,128 of 221,711 npm entries; 92.3% are range-only and out of
> POC scope — see decision #3).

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

- **`build-fst-full`** — full rebuild from OSV ZIP. Expands `affected[].versions[]`
  into `(pkg, version)` keys. Runs weekly + manual.
- **`build-fst-delta`** — incremental from `modified_id.csv`. Same expansion
  logic. Runs hourly.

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

1. **WF1 builds + uploads artifact.** `make act-build-fst` runs end-to-end locally, producing a `bundle.tar.gz` with valid `manifest.json` (including `pkg_version_pairs > advisory_count`) + non-empty `npm/fst.bin`. Same target succeeds when triggered via `gh workflow run build-fst.yml`.

2. **WF2 applies delta + uploads new artifact.** `make act-delta-fst` runs locally, downloads the previous bundle, applies `modified_id.csv` deltas (expanding new versions), writes a new bundle with an updated cursor and increased `pkg_version_pairs` in the manifest. Same in GHA via `gh workflow run`.

3. **Lib consumer example + bench reproduce.**
   - `make run-fst-consumer` downloads the artifact via `gh` API and prints, at minimum, one `(pkg, version) → vulnerable=true` for a known-bad pair and one `(pkg, version) → vulnerable=false` for the patched sibling of that same package.
   - `make ram-compare` produces a `bench/RAMCOMPARE.md` (composite-key workload) whose table matches what's embedded in `README.md` (via `make readme-bench-table`).

4. **Correctness tests pass.**
   - `make test` includes the property test (Phase 5.1, with the version-distinguishing assertion) and round-trip delta test (Phase 5.2). Both pass.
   - `bash scripts/test-act-build-fst.sh` exits 0.

---

## File map

### Created
```
internal/fst/
  engine.go              # the public Engine + Config + lookup pipeline
  bundle.go              # tarball pack/unpack, manifest schema
  builder.go             # FST construction from advisories, composite keys
  key.go                 # compositeKey(pkg, version) helper (single source of truth)
  delta.go               # apply-delta logic, secondary update, compaction
  engine_test.go         # unit tests
  engine_property_test.go
  delta_test.go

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

- **Range-only advisories without an enumerated `versions[]` list.** Resolving these requires a per-ecosystem registry version index (npm registry, PyPI simple index, etc.) to materialize the range into discrete versions. POC counts these in `manifest.skipped_ranges` and moves on. Phase 2 work.
- **Version normalization (SemVer canonicalization, `v`-prefix stripping, etc.).** Lookups must pass the exact string OSV uses. If callers normalize, the same normalizer must be applied on both sides — deferred until a concrete mismatch is observed.
- **Library auto-poll mode** (lib hits OSV directly without worker). Phase 2 — current POC is worker-mode only.
- **Public CDN distribution via GH Releases.** User chose GHA artifacts. Releases path can be added later.
- **Replacing bloom in the existing public API surface.** New subpackage, parallel path.
- **Sigstore signing / cosign / supply-chain hardening.** Future work.
- **Multi-tenant snapshot stores.** Future work.
- **Tombstone handling for retracted advisories.** WF1 weekly reset covers this implicitly.
- **Range queries (`AllVulnerableVersionsOf(pkg)`).** The composite-key layout makes this trivial to add later (FST prefix iteration on `pkg\x00`) without a schema change, but the POC ships only exact-match lookup.
