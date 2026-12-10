# LSM secondary structure bench (auto-generated)

> Workload: `pkg\x00version` composite keys, same shape the FST engine handles.
> Each (mode, size) measured in an isolated subprocess (build scratch fully GC'd).
> Reproduce: `mise run lsm-bench`.

## Decision: `map[string]struct{}`

Operating threshold (N=10 000, the compaction threshold in [ADR-0004](../docs/adr/0004-lsm-incremental.md)): `map` — HeapAlloc 0.82 MB, lookup-hit 7.0 ns, lookup-miss 11.2 ns, insert 18.4 ns/op.

Rationale: secondary sits in front of the FST in the lookup pipeline; every query pays its lookup cost. `map` is O(1) on both insert and lookup; the modest RAM premium over `sorted_slice` (~0.26 MB at threshold) is irrelevant against a per-shard FST baseline of multiple MB. `skiplist_diy` loses on both RAM and latency. All candidates are stdlib-only — no external dep meets the 1.3× threshold to displace the stdlib winner.

## N = 100

| Mode | HeapAlloc | Bytes/key | Insert ns/op | Lookup-hit ns/op | Lookup-miss ns/op | Iter (µs) |
|---|---:|---:|---:|---:|---:|---:|
| `map` | 0.17 MB | 1786.1 | 108 | 10 | 14 | 7 |
| `sorted_slice` | 0.17 MB | 1820.4 | 95 | 60 | 30 | 0 |
| `skiplist_diy` | 0.19 MB | 2003.5 | 289 | 96 | 44 | 5 |

## N = 1000

| Mode | HeapAlloc | Bytes/key | Insert ns/op | Lookup-hit ns/op | Lookup-miss ns/op | Iter (µs) |
|---|---:|---:|---:|---:|---:|---:|
| `sorted_slice` | 0.21 MB | 218.2 | 122 | 74 | 80 | 0 |
| `map` | 0.24 MB | 256.5 | 35 | 15 | 15 | 176 |
| `skiplist_diy` | 0.34 MB | 356.8 | 163 | 123 | 118 | 12 |

## N = 10000

| Mode | HeapAlloc | Bytes/key | Insert ns/op | Lookup-hit ns/op | Lookup-miss ns/op | Iter (µs) |
|---|---:|---:|---:|---:|---:|---:|
| `sorted_slice` | 0.55 MB | 58.2 | 497 | 120 | 100 | 3 |
| `map` | 0.82 MB | 86.0 | 18 | 7 | 11 | 970 |
| `skiplist_diy` | 1.80 MB | 188.5 | 195 | 203 | 155 | 257 |

## N = 100000

| Mode | HeapAlloc | Bytes/key | Insert ns/op | Lookup-hit ns/op | Lookup-miss ns/op | Iter (µs) |
|---|---:|---:|---:|---:|---:|---:|
| `sorted_slice` | 4.18 MB | 43.8 | 5238 | 190 | 109 | 24 |
| `map` | 6.00 MB | 62.9 | 23 | 9 | 24 | 14372 |
| `skiplist_diy` | 16.40 MB | 172.0 | 296 | 305 | 196 | 5528 |

