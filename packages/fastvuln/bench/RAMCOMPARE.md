# RAM comparison — OSV `npm` shard, full catalog (auto-generated)

> Every representation below holds the **complete** set of vulnerable version ranges for the shard — 100% of advisories, every CVE, range-only and enumerated alike. They are all deterministic and registry-free; the only thing that differs is **in-memory size**. `fst_ranges` is the engine that ships (see [`docs/adr/0001-fst-engine.md`](../docs/adr/0001-fst-engine.md)); the rest are reference points — the same range set held naively in a Go slice/map, and the raw OSV dump held as-is.

_Go go1.25.0 on darwin/arm64 · dataset 344643219 bytes uncompressed · generated 2026-05-31T01:07:51Z_

| Representation | Entries | HeapAlloc | HeapInuse | Serialized | Bytes/entry | Build (ms) | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `baseline` | — | 0.21 MB | 0.71 MB | — | — | 0 | go runtime overhead with the dataset on disk but nothing loaded (floor) |
| `fst_ranges` | 247460 ranges | 8.45 MB | 8.98 MB | 6.20 MB | 35.8 | 11062 | the engine: FST(pkg)→packed ranges blob + front-coded dicts; 216642 pkgs, 7963 versions, 219996 advisories |
| `slice_ranges` | 247460 ranges | 29.13 MB | 33.44 MB | — | 123.4 | 10650 | every vulnerable range in a flat []struct (full coverage, no lookup index) |
| `map_ranges` | 247460 ranges | 52.85 MB | 60.41 MB | — | 224.0 | 10907 | every vulnerable range in map[pkg][]struct (full coverage, naive Go map) |
| `rawjson` | 219997 records | 357.71 MB | 449.82 MB | 328.68 MB | 1705.0 | 9309 | every OSV record body in []byte — the full catalog held as-is (worst case) |

## Reproduce
```bash
mise run ram-compare                                     # all modes, npm shard
RAMCOMPARE_ECO=PyPI mise run ram-compare                 # different shard
mise run ram-compare-all                                 # every OSV shard, the engine
go run ./bench/cmd/ramcompare -mode fst_ranges -ecosystem npm
```

CI: `.github/workflows/ram-compare.yml` runs weekly and on-demand, uploads this file and the JSON results as artifacts.
