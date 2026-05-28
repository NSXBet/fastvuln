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
artifact and answers `IsKnownVulnerable(ecosystem, package) bool` deterministic,
zero false positives, ~sub-µs lookup, ~5 MB RAM for all OSV ecosystems
combined.

---

## Decisions locked (do NOT re-grill)

| # | Decision | Rationale |
|---|---|---|
| 1 | **POC location**: new subpackage `internal/fst/` | Coexists with bloom. Smaller blast radius, ship faster, deprecate bloom later if FST proves itself. |
| 2 | **FST content**: only package names (`pkg_name → uint64`) | Same surface as bloom (names only), but deterministic. Version range layer = phase 2. |
| 3 | **Delta apply**: **LSM** — vellum FST (immutable base) + secondary (mutable) | User requirement: "atualização incremental sem rebuild a cada tick". |
| 4 | **Secondary structure**: TBD via dedicated benchmark | See [Phase 2.1](#phase-21-bench-secondary-lsm-structures). User explicitly asked for empirical decision, not handwaved. |
| 5 | **Storage**: GitHub Actions artifacts (both state AND public dump) | User chose "Tudo em GHA artifact" knowingly of the GH-token / 90-day-retention tradeoffs. |
| 6 | **Repo**: same repo (`NSXBet/fastvuln`) | Less repo overhead. Artifacts attached to runs in the same repo. |
| 7 | **Ecosystems**: configurable input on workflow, default `npm` | Generic worker, focused POC default. |
| 8 | **Mode**: worker mode only (lib consumes pre-built bundle) | Avoids OSV bandwidth bottleneck (~100 GB/3 months/pod in lib-mode). Lib-mode auto-poll = phase 2. |
| 9 | **Cron**: WF1 weekly (`0 3 * * 0`) + manual; WF2 hourly (`0 * * * *`) | WF1 = full reset/safety net. WF2 = near-real-time delta. |
| 10 | **Compaction trigger**: threshold-based, default 1000 keys in secondary | Predictable RAM ceiling. Configurable via flag. |
| 11 | **Tombstones**: ignore in POC | OSV rarely removes advisories. WF1 weekly reset handles state drift. |
| 12 | **API surface**: minimal — 3 functions | `OpenFromGitHubArtifact(ctx, Config)`, `engine.IsKnownVulnerable(eco, pkg) bool`, `engine.Close()`. Refresh in background goroutine with default interval. |
| 13 | **Bundle format**: single tarball | `manifest.json` + per-shard `<shard>/fst.bin` + per-shard `<shard>/advisories.{pb,json.gz}`. ~3-5 MB total for npm. |
| 14 | **Bootstrap behavior**: fail-fast in `Open()` | Returns error if no artifact found; caller decides fallback (crash, alternative engine, etc.). |
| 15 | **WF2 failure mode**: exit 1, do **not** overwrite artifact | Previous artifact stays valid. WF1 weekly is reset. |
| 16 | **act + Makefile**: a Makefile with `act-*` targets | Targets: `act-check`, `act-install`, `act-build-fst`, `act-delta-fst`, `act-ram-compare`. |
| 17 | **README**: top-down rewrite | Hook → Bench table → Use → Worker → Reproduce. Replaces current bloom-led README. Bloom history moves to footnote or `docs/legacy-bloom.md`. |
| 18 | **README bench table**: single-shard comparative (bloom vs FST vs alternatives) | Tells the "why FST" story. Reproduces via `make ram-compare`. |

---

## Deferred to implementation session

These are intentionally not over-specified — let the implementation choose
consistent with the locked decisions above:

- **Secondary LSM structure**: bench-driven in Phase 2.1.
- **Exact `manifest.json` schema**: follow existing `filter/snapshot.go` conventions (magic bytes + version + CRC32C trailer).
- **Exact Go signatures**: write per decision #12.
- **Snapshot format version magic bytes**: use `"FVFST01"` or similar 8-byte magic.
- **Goroutine refresh cadence default**: 5 minutes (configurable via Config).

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
not hand-typed.

- [ ] Add `make ram-compare` to a verifiable target that writes both `bench/RAMCOMPARE.md` and `bench/ramcompare-npm.json`. (Already exists — confirm.)
- [ ] Confirm `bench/RAMCOMPARE.md` table can be embedded as-is into the new README via a small script (`scripts/embed-bench-table.sh` extracts the markdown table and substitutes between `<!-- BENCH_TABLE_START -->` / `<!-- BENCH_TABLE_END -->` markers in README).
- [ ] Write the top-down README structure (see [Phase 6](#phase-6--docs)).

### Phase 2 — Engine core

#### Phase 2.1 — Bench: secondary LSM structures

**Deliverable:** `bench/cmd/lsmsecondary/main.go` + `bench/LSM-SECONDARY.md`.

Candidates to bench (all measured on real npm pkg names sampled from
`$BENCH_CACHE/npm/extracted/`):

| Mode | Stdlib only? | Notes |
|---|:-:|---|
| `map` | ✅ | `map[string]struct{}` + sort at compaction |
| `sorted_slice` | ✅ | `[]string` sorted + `slices.BinarySearch` + insert via shift |
| `skiplist_diy` | ✅ | Hand-rolled probabilistic skip list (~150 LOC) |
| `art` | ❌ (dep) | `github.com/plar/go-adaptive-radix-tree` |
| `btree` | ❌ (dep) | `github.com/google/btree` |

Sizes to measure: 100, 1 000, 10 000, 100 000 (last one for upper-bound sanity).

Metrics per (mode, size):
- Insert ns/op (insert N keys from scratch)
- Lookup-hit ns/op
- Lookup-miss ns/op
- Ordered iteration total time (extract all keys sorted)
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
    // base FST per shard (vellum)
    // secondary (chosen in 2.1) per shard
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

// IsKnownVulnerable returns true iff `pkg` is in the deterministic vuln set
// for `eco`. Zero false positives.
func (e *Engine) IsKnownVulnerable(eco, pkg string) bool

func (e *Engine) Close() error
```

**Internal lookup pipeline** (per query):
```
secondary[pkg] ? → true
fst.Get(pkg) ? → true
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
  - Build FST + advisories cache
  - Write tarball

fastvuln-fst apply-delta --ecosystems=npm --in=bundle.tar.gz --out=new-bundle.tar.gz
  - Unpack bundle
  - Fetch modified_id.csv
  - Diff vs cursor in manifest
  - Fetch changed advisories (only those after cursor)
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
        "fst_sha256": "...",
        "fst_size_bytes": 5242880,
        "secondary_entries": 47
      }
    }
  }
  ```
- Per-shard layout inside the tarball:
  - `<shard>/fst.bin` — vellum bytes
  - `<shard>/advisories.json.gz` — gzipped JSON map `{advisory_id: [pkg, ...]}`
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

    for _, pkg := range []string{"lodash", "definitely-not-a-real-pkg-xyz123"} {
        vuln := engine.IsKnownVulnerable("npm", pkg)
        fmt.Printf("%-40s vulnerable=%v\n", pkg, vuln)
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
Given: N random package names (sampled from real npm names + synthetic)
Build FST from N names
For every name in N: assert IsKnownVulnerable("npm", name) == true
For 1000 random non-N names: assert IsKnownVulnerable("npm", name) == false
```

Run as part of `make test`.

#### 5.2 — Delta round-trip test

`internal/fst/delta_test.go`:

```
Given: base set of N names, delta set of M new names
A := build FST from (N ∪ M) from scratch
B := build FST from N, apply M as deltas via secondary, compact
Assert: A.Shards() == B.Shards() AND for every name in (N ∪ M),
        A.IsKnownVulnerable(name) == B.IsKnownVulnerable(name) == true
```

This proves the LSM apply path produces equivalent state to a clean rebuild.

#### 5.3 — `act` integration smoke test

`scripts/test-act-build-fst.sh`:
1. `make act-build-fst`
2. Find the bundle.tar.gz produced
3. Unpack, verify `manifest.json` exists, `npm/fst.bin` is non-empty
4. Run `examples/fst-consumer` against it (offline path: read bundle from local path) and check that `lodash` returns vulnerable=true

### Phase 6 — Docs

#### 6.1 — README rewrite

New top-level `README.md` structure:

```markdown
# fastvuln

Deterministic vulnerability lookup in **2.46 MB** of RAM.

## Benchmarks

<!-- BENCH_TABLE_START -->
| Mode | Entries | HeapAlloc | Serialized | Deterministic? |
|---|---:|---:|---:|:-:|
| bloom (probabilistic) | 216k | 0.63 MB | 0.37 MB | no (0.1% FP) |
| **FST (vellum)** | 216k | 4.26 MB | **2.46 MB** | **yes** |
| sorted slice | 216k | 8.74 MB | — | yes |
| map[string] | 216k | 12.51 MB | — | yes |
| raw JSON | 220k | 357 MB | — | yes |
<!-- BENCH_TABLE_END -->

Reproduce: `make ram-compare`. See [bench/RAMCOMPARE-ALL.md](bench/RAMCOMPARE-ALL.md) for all 44 OSV ecosystems.

## Use the library

```go
engine, _ := fst.OpenFromGitHubArtifact(ctx, fst.Config{
    Repo:   "NSXBet/fastvuln",
    Token:  os.Getenv("GITHUB_TOKEN"),
    Shards: []string{"npm"},
})
defer engine.Close()
if engine.IsKnownVulnerable("npm", "lodash") { ... }
```

## Run your own worker

Two GitHub Actions handle the data:

- **`build-fst-full`** — full rebuild from OSV ZIP. Runs weekly + manual.
- **`build-fst-delta`** — incremental from `modified_id.csv`. Runs hourly.

Both publish to the same GHA artifact `fastvuln-fst-bundle`. Test locally:

```bash
make act-build-fst    # runs WF1 via act
make act-delta-fst    # runs WF2 via act
```

## Reproduce benchmarks

```bash
make ram-compare          # bloom vs FST (single shard, ~2 min)
make ram-compare-all      # all 44 OSV ecosystems (~15 min first time)
make lsm-bench            # secondary LSM structure comparison
```

## Architecture

See [bench/DESIGN.md](bench/DESIGN.md) for the design rationale, [bench/DEPLOY.md](bench/DEPLOY.md) for the deployment model, and [bench/FST-POC-PLAN.md](bench/FST-POC-PLAN.md) (this file's source) for the implementation contract.

## Legacy bloom-based engine

The original bloom-filter engine is preserved at `filter/`. It still works; the FST engine is the recommended default for new deployments. See [docs/legacy-bloom.md](docs/legacy-bloom.md) for migration notes.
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

1. **WF1 builds + uploads artifact.** `make act-build-fst` runs end-to-end locally, producing a `bundle.tar.gz` with valid `manifest.json` + non-empty `npm/fst.bin`. Same target succeeds when triggered via `gh workflow run build-fst.yml`.

2. **WF2 applies delta + uploads new artifact.** `make act-delta-fst` runs locally, downloads the previous bundle, applies `modified_id.csv` deltas, writes a new bundle with an updated cursor in the manifest. Same in GHA via `gh workflow run`.

3. **Lib consumer example + bench reproduce.**
   - `make run-fst-consumer` downloads the artifact via `gh` API and prints `lodash → vulnerable=true`, `definitely-not-a-real-pkg-xyz123 → vulnerable=false`.
   - `make ram-compare` produces a `bench/RAMCOMPARE.md` whose table matches what's embedded in `README.md` (via `make readme-bench-table`).

4. **Correctness tests pass.**
   - `make test` includes the property test (Phase 5.1) and round-trip delta test (Phase 5.2). Both pass.
   - `bash scripts/test-act-build-fst.sh` exits 0.

---

## File map

### Created
```
internal/fst/
  engine.go              # the public Engine + Config + lookup pipeline
  bundle.go              # tarball pack/unpack, manifest schema
  builder.go             # FST construction from advisories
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
- [`bench/RAMCOMPARE.md`](RAMCOMPARE.md) — single-shard bench (npm).
- [`bench/RAMCOMPARE-ALL.md`](RAMCOMPARE-ALL.md) — all 44 OSV ecosystems combined.
- [`filter/snapshot.go`](../filter/snapshot.go) — existing magic-bytes + CRC32C convention to follow.
- [`filter/filter.go`](../filter/filter.go) — existing `atomic.Pointer` RCU swap pattern to reuse.

---

## Out of scope (explicit non-goals)

- **Version-range layer** (packed u64 ranges to answer `IsVulnerable(pkg, version)`). Phase 2 of FST work.
- **Library auto-poll mode** (lib hits OSV directly without worker). Phase 2 — current POC is worker-mode only.
- **Public CDN distribution via GH Releases.** User chose GHA artifacts. Releases path can be added later.
- **Replacing bloom in the existing public API surface.** New subpackage, parallel path.
- **Sigstore signing / cosign / supply-chain hardening.** Future work.
- **Multi-tenant snapshot stores.** Future work.
- **Tombstone handling for retracted advisories.** WF1 weekly reset covers this implicitly.
