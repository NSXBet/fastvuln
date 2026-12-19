# RAM comparison — OSV `npm` shard, full catalog (auto-generated)

> Every representation below holds the **complete** set of vulnerable version ranges for the shard — 100% of advisories, every CVE, range-only and enumerated alike. They are all deterministic and registry-free; the only thing that differs is **in-memory size**. `fst_ranges` is the engine that ships (see [`docs/adr/0001-fst-engine.md`](../docs/adr/0001-fst-engine.md)); the rest are reference points — the same range set held naively in a Go slice/map, and the raw OSV dump held as-is.

_Go go1.26.12 on darwin/arm64 · dataset 399347888 bytes uncompressed · generated 2026-12-19T23:51:27Z_

| Representation | Entries | HeapAlloc | HeapInuse | Serialized | Bytes/entry | Build (ms) | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `baseline` | — | 0.28 MB | 0.63 MB | — | — | 0 | go runtime overhead with the dataset on disk but nothing loaded (floor) |
| `fst_ranges` | 281199 ranges | 7.97 MB | 8.48 MB | 5.67 MB | 29.7 | 27210 | the engine: MARISA trie(pkg)→packed ranges blob + front-coded dicts; 229664 pkgs, 11028 versions, 234595 advisories |
| `slice_ranges` | 281199 ranges | 30.12 MB | 32.59 MB | — | 112.3 | 26628 | every vulnerable range in a flat []struct (full coverage, no lookup index) |
| `map_ranges` | 281199 ranges | 56.78 MB | 62.34 MB | — | 211.7 | 26935 | every vulnerable range in map[pkg][]struct (full coverage, naive Go map) |
| `rawjson` | 234596 records | 414.68 MB | 530.23 MB | 380.85 MB | 1853.5 | 25799 | every OSV record body in []byte — the full catalog held as-is (worst case) |

## Reproduce
```bash
mise run ram-compare                                     # all modes, npm shard
RAMCOMPARE_ECO=PyPI mise run ram-compare                 # different shard
mise run ram-compare-all                                 # every OSV shard, the engine
go run ./bench/cmd/ramcompare -mode fst_ranges -ecosystem npm
```

CI: `.github/workflows/ram-compare.yml` runs weekly and on-demand, uploads this file and the JSON results as artifacts.
