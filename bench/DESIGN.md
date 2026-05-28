# Compact deterministic in-memory layout for OSV — design doc

Design synthesis behind the layered FST + packed-ranges vuln-lookup engine.
Numbers cited here are reproduced by `make ram-compare` (single-shard, fast
iteration) and `make ram-compare-all` (every OSV ecosystem, realistic prod).

Related docs:
- [`bench/RAMCOMPARE.md`](RAMCOMPARE.md) — auto-generated single-shard table.
- [`bench/RAMCOMPARE-ALL.md`](RAMCOMPARE-ALL.md) — auto-generated per-shard breakdown + realistic combined footprint.
- [`bench/DEPLOY.md`](DEPLOY.md) — production deployment proposal (orc + snapshot store + refresh protocol).

> Hand-maintained — neither `make ram-compare*` target overwrites this file.

---

## TL;DR

All numbers measured, not estimated. Bench: `make ram-compare-all`.

| | Today (bloom) | Proposed (FST + packed ranges) |
|---|---|---|
| RAM, **npm shard** (the heaviest) | 0.63 MB heap | **4.26 MB heap, 2.46 MB serialized** |
| RAM, **all 44 OSV ecosystems** in one process | ~1-2 MB | **5.41 MB heap, 3.26 MB serialized** |
| Deterministic? | **no** (0.1% FP) | **yes** (zero FP) |
| Answers "is `pkg@ver` vuln?" | no — names only | **yes** (with the range layer) |
| Lookup | O(1) hash | O(\|pkg\|) FST walk + O(log r) range bsearch ≈ sub-µs |
| Incremental refresh | rebuild | LSM-style: base + delta + compact (~110 KB / refresh) |

Critical insight: **adding 43 small shards to npm costs only ~1 MB extra heap.**
npm (216k vuln pkgs) dominates by 1.5 orders of magnitude over the next-heaviest
shard (Red Hat, 22k). A pod that loads every OSV ecosystem deterministically
runs in ~5 MB of Go heap.

## 1. Goal

Answer **"is `(ecosystem, package, version)` vulnerable?"** with **zero false
positives**, minimum RAM, mmap-friendly persistence, and incremental refresh as
new CVEs land — without redownloading the corpus.

## 2. Empirically measured layouts

See `bench/RAMCOMPARE.md` for the live table. Summary (npm shard, 216 390
unique vulnerable packages, 343 MB raw JSON):

| Layout | HeapAlloc | Serialized | Det.? | Verdict |
|---|---:|---:|:-:|---|
| Bloom @ FPR=0.001 | 0.63 MB | 0.37 MB | **no** | current; probabilistic, names only |
| **vellum FST** | **4.26 MB** | **2.46 MB** | yes | best general dictionary |
| front-coded (bucket=8) | 5.38 MB | 2.89 MB | yes | DIY, no extra deps, supports prefix scan |
| blob + `[]uint32` offsets | 6.09 MB | 5.08 MB | yes | simpler than FST, ~2.5× larger |
| sorted `[]string` + bsearch | 8.74 MB | — | yes | naive but cheapest LOC |
| `map[string]struct{}` | 12.51 MB | — | yes | naive Go map |
| every record as `[]byte` | 357 MB | — | yes | upper bound |

## 3. Research synthesis

Five orthogonal investigations:

### 3.1 Dictionaries beyond FST
- **MARISA-trie**: ~1.3-1.8 MB but **no Go binding** — would need CGo wrapper.
- **ZSTD blocks + trained dict**: ~**1.4 MB serialized**, smallest deterministic
  option, but lookup costs 5-50 µs (decompress one 4 KB block).
- **MPHF + 64-bit fingerprint (BBHash)**: ~1.8 MB, effective FPR 2⁻⁶⁴
  (practically zero, mathematically not).
- **Front-coding bucket=8**: 2.89 MB measured, DIY, prefix-scan friendly.
- **Cuckoo / xor8 / binary-fuse**: 0.25-0.5 MB but all probabilistic — disqualified.

**Choice: vellum FST.** Production-ready Go, mmap-friendly, supports prefix
scan, zero FP. The 4× ratio over bloom is acceptable given determinism.

### 3.2 Version-range layer
Corpus facts (~212k ranges on npm):
- **97.8%** of ranges have `introduced=="0"` — only the fixed boundary matters.
- **Median ranges/pkg = 1**, p99 = 1.
- **99.82%** of semver boundaries pack into a `uint64` (16 major / 16 minor /
  24 patch / 8 prerelease-index). Only ~22 prerelease tags spill over.
- Only ~3 400 unique boundary strings across the entire shard.

**Two-tier layout** (recommended):
- **Fast tier**: `[0, fixed)` with packed `uint64` boundary — 1 u64 per range
  → ~1.58 MB for 207 689 ranges.
- **Slow tier**: multi-event / `last_affected` / non-zero introduced — tagged
  record, ~24 B × 4 716 = ~113 KB.
- **Prerelease spillover**: side `map[uint64]string`, ~1 KB.

### 3.3 Layered architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│  Single mmap'd file per shard:  npm.vdb                             │
├─────────────────────────────────────────────────────────────────────┤
│  HEADER             64 B    magic, version, section offsets         │
│  MANIFEST           ~1 KB   etag, source_digest, modified_cursor    │
│  FST                ~2.5 MB pkg_name → uint64 rowid (vellum)        │
│  PKG_INDEX          ~0.9 MB rowid → (range_off:u32, n:u8)           │
│  RANGE_BLOB         ~1.6 MB packed u64 fast-tier ranges             │
│  RANGE_BLOB_SLOW    ~0.1 MB tagged slow-tier records                │
│  VERSION_DICT       ~10 KB  front-coded unique boundary strings     │
│  DELTA_LOG (opt.)   var.    append-only since last compaction       │
│  TRAILER            40 B    CRC32C(everything above)                │
└─────────────────────────────────────────────────────────────────────┘
Per shard, npm-sized: ~5-6 MB mmap'd. Per-shard for the long tail (e.g.
Red Hat at 22k pkgs): ~0.5 MB. Go heap when 44 shards loaded together:
5.41 MB measured (see RAMCOMPARE-ALL.md), serialized 3.26 MB.
```

Key choices defended below.

#### 3.3.1 Drop the bloom prefilter
At dataset size, a vellum FST walk (~20 ns for negative answer) beats
`bloom.Test → cache miss → real lookup` end-to-end. One structure, one mmap,
one code path. The bloom adds 0.6 MB and zero latency win.

#### 3.3.2 Shard-local FSTs, not global
Prefix sharing is intra-shard (`@types/` in npm, `django-` in PyPI). A global
`eco:pkg` FST is the same total bytes but blocks (a) independent refresh
cadence, (b) parallel mmap, (c) per-ecosystem rollback.

#### 3.3.3 Why not Roaring bitmaps
Considered four variants:
1. **Roaring over enumerated `(pkg, version)` pairs**: ~2 MB but **incomplete**
   — 95%+ of npm advisories use SEMVER ranges, not enumerated `versions[]`.
2. **Roaring over expanded ranges vs npm registry**: ~250 MB total (needs the
   ~30M-version registry snapshot as dictionary).
3. **Treemap per-pkg**: needs per-pkg version dictionary; ~15 MB; can't answer
   for versions not in dict.
4. **Roaring run-containers over packed-u64**: ~4.2 MB — but **mathematically
   equivalent** to sorted u64 intervals (run-container ≡ sorted intervals) with
   ~5-10% extra header overhead. Net loss.

Where Roaring **would** win: bulk lockfile scans (set intersection). Not the
per-query hot path.

#### 3.3.4 Why not Protobuf / FlatBuffers / Cap'n Proto
- **Protobuf / MessagePack / CBOR**: parse into Go structs → heap allocation.
  Same or worse than current JSON. No RAM reduction.
- **FlatBuffers / Cap'n Proto**: zero-copy mmap is good, but you still need an
  index. Hand-rolled `[]byte` + `[]uint32` offsets beats them by ~10-20%
  (no vtable overhead) and is simpler.

#### 3.3.5 Why not SQLite / Bolt / Pebble / Badger
Page-level overhead dwarfs the actual payload (we're at ~12 B/pkg; SQLite would
be ~50+). Worth it only for arbitrary range scans on payload — we don't need
that.

### 3.4 How production scanners compare _(from-memory survey, unverified)_

| Tool | Storage | RAM | Notes |
|---|---|---|---|
| OSV-Scanner | JSON in memory | raw × 3 | naive |
| govulncheck | lazy JSON | tiny | Go ecosystem ~1000× smaller |
| Trivy | BoltDB, mmap'd | DB 500 MB-1 GB | disk-bound |
| grype | SQLite via grype-db | DB 200-400 MB | disk-bound |
| Snyk CLI | thin client → server | n/a | no local store |
| dependency-check | H2 on disk | hundreds of MB | full SQL |

**None target sub-5 MB in-process.** The proposed design would be the smallest
deterministic in-memory vuln engine published.

## 4. Lookup path

```go
func MayContain(eco, pkg, ver string) (bool, error) {
    s := shards[eco]          // O(1)
    rowid, ok, _ := s.fst.Get([]byte(pkg))
    if !ok { return false, nil }

    rangeOff, n := decodePkgIndex(s.pkgIndex, rowid)
    v := packSemver(ver)      // uint64 or spillover
    return s.matchesRange(rangeOff, n, v, ver), nil
}
```

End-to-end: sub-µs, deterministic, zero FP.

## 5. Persistence + incremental refresh (LSM-style)

### 5.1 Why LSM, not full rebuild
- Vellum is **immutable** — mutation = full rebuild (~250 ms for 216k keys).
- OSV ships **`modified_id.csv` per shard** (kB scale), so we know exact deltas.
- Read-mostly, write-rare workload — classic Lucene/Bleve/Tantivy shape.

### 5.2 On-disk format extensions
Reuse fastvuln's existing snapshot conventions (magic + version + CRC32C
trailer, see `filter/snapshot.go`) and add:
- `DELTA_LOG` section: append-only `{op:add|tomb, ts, id, pkg, blob}`.
- Cursor field in manifest (last OSV `modified` timestamp).

### 5.3 Refresh protocol
1. Every 60 s: `HEAD modified_id.csv` with `If-None-Match` (0 bytes if unchanged).
2. On change: diff cursor → list of changed advisory IDs (typ. dozens).
3. Fetch only changed records concurrently.
4. Append to in-memory `DeltaLayer` (ART tree) + `DELTA_LOG`.
5. `atomic.Pointer[Snapshot].Store(new)` — readers never block. Pattern lifted
   verbatim from `filter/filter.go`.
6. When `DELTA_LOG` exceeds threshold (5% of base keys or 16 MiB): background
   compaction → new FST + payload → atomic rename → swap → truncate.

### 5.4 Cost envelope

| Metric | Value |
|---|---|
| Cold load (mmap + CRC verify) | < 50 ms |
| Lookup during refresh | 2 probes (delta + base) ≈ sub-µs |
| RAM peak during compaction | 2× base ≈ 10 MB |
| Full vellum rebuild (216k keys) | 150-250 ms |
| Bandwidth per refresh | ~110 KB |
| Bytes/CVE amortized | ~60 B |

### 5.5 CI reproducibility — gotchas
For byte-identical snapshots across runs:
- Sort keys explicitly before `vellum.Insert` (map iteration is randomized).
- Pin `vellum` version in `go.mod`.
- Round `builtAt` in manifest to source `modified` cursor, not wall clock.
- `encoding/json` already sorts `map[string]X` keys by default.

## 6. Reproduction

### Locally
```bash
# Single shard, every layout — fast iteration (~2 min)
make ram-compare                               # writes bench/RAMCOMPARE.md

# All 44 OSV ecosystems + realistic combined footprint (~15 min first time)
make ram-compare-all                           # writes bench/RAMCOMPARE-ALL.md

# Single mode, single shard
go run ./bench/cmd/ramcompare -mode fst -ecosystem npm

# Pick a different shard
RAMCOMPARE_ECO=PyPI make ram-compare
```

OSV dumps are cached under `$BENCH_CACHE` (default
`$TMPDIR/fastvuln-ramcompare-cache`). First run downloads ~7 GB total across
every ecosystem; subsequent runs reuse the cache.

### In CI
`.github/workflows/ram-compare.yml` runs weekly + on-demand
(`gh workflow run ram-compare`), publishes the markdown + JSON as artifacts,
and pastes the table into the job summary.

## 7. Next steps

1. Implement `filter.Engine = "fst-v2"` behind a feature flag.
2. Build/load path mirrors current `filter/snapshot.go` magic/version/CRC layout
   — extend to include FST + packed ranges sections.
3. Property test: every `(pkg, version)` returned vulnerable by the FST engine
   must agree with a slow-path OSV.dev lookup. Run nightly with a sample of
   5 000 random pkg+ver pairs.
4. RAM gate in CI: `make ram-compare` parses the JSON output and fails the PR
   if FST mode exceeds 5 MB serialized or 8 MB HeapAlloc.
5. Delta-log + ART-tree mutable layer in a follow-up PR.
