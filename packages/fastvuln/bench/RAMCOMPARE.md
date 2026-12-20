# RAM comparison — OSV `npm` shard, full catalog (auto-generated)

> Every representation below holds the **complete** set of vulnerable version ranges for the shard — 100% of advisories, every CVE, range-only and enumerated alike. They are all deterministic and registry-free; the only thing that differs is **in-memory size**. `marisa_ranges` is the engine that ships ([ADR-0023](../../../docs/adr/0023-marisa-package-index.md)) and `fst_ranges` the vellum FST it replaced; the rest are reference points — the same range set held naively in a Go slice/map, and the raw OSV dump held as-is.

_Go go1.26.12 on darwin/arm64 · dataset 399347888 bytes uncompressed · generated 2026-12-20T00:06:09Z_

| Representation | Entries | HeapAlloc | HeapInuse | Serialized | Bytes/entry | Build (ms) | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `baseline` | — | 0.27 MB | 0.66 MB | — | — | 0 | go runtime overhead with the dataset on disk but nothing loaded (floor) |
| `marisa_ranges` | 281199 ranges | 7.97 MB | 8.44 MB | 5.67 MB | 29.7 | 28246 | the engine: MARISA trie(pkg)→packed ranges blob + front-coded dicts; 229664 pkgs, 11028 versions, 234595 advisories |
| `fst_ranges` | 281199 ranges | 8.51 MB | 8.95 MB | 6.82 MB | 31.7 | 28419 | the engine before ADR-0023: vellum FST(pkg)→the same ranges blob and dicts |
| `slice_ranges` | 281199 ranges | 30.12 MB | 32.49 MB | — | 112.3 | 27669 | every vulnerable range in a flat []struct (full coverage, no lookup index) |
| `map_ranges` | 281199 ranges | 56.78 MB | 62.23 MB | — | 211.7 | 27468 | every vulnerable range in map[pkg][]struct (full coverage, naive Go map) |
| `rawjson` | 234596 records | 414.68 MB | 530.23 MB | 380.85 MB | 1853.5 | 26479 | every OSV record body in []byte — the full catalog held as-is (worst case) |

## Reproduce
```bash
mise run ram-compare                                     # all modes, npm shard
RAMCOMPARE_ECO=PyPI mise run ram-compare                 # different shard
mise run ram-compare-all                                 # every OSV shard, the engine
go run ./bench/cmd/ramcompare -mode marisa_ranges -ecosystem npm
```

CI: `.github/workflows/ram-compare.yml` runs weekly and on-demand, uploads this file and the JSON results as artifacts.
