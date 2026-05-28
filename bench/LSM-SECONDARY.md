# LSM secondary structure bench (auto-generated)

> Workload: `pkg\x00version` composite keys, same shape the FST engine handles.
> Each (mode, size) measured in an isolated subprocess (build scratch fully GC'd).
> Reproduce: `make lsm-bench`.

## Decision: `map[string]struct{}`

Operating threshold (N=10 000 per [`FST-POC-PLAN.md`](FST-POC-PLAN.md) decision #11): `map` — HeapAlloc 0.82 MB, lookup-hit 11.5 ns, lookup-miss 15.2 ns, insert 22.0 ns/op.

Rationale: secondary sits in front of the FST in the lookup pipeline; every query pays its lookup cost. `map` is O(1) on both insert and lookup; the modest RAM premium over `sorted_slice` (~0.26 MB at threshold) is irrelevant against a per-shard FST baseline of multiple MB. `skiplist_diy` loses on both RAM and latency. All candidates are stdlib-only — no external dep meets the 1.3× threshold to displace the stdlib winner (decision rule from FST-POC-PLAN Phase 2.1).

## N = 100

| Mode | HeapAlloc | Bytes/key | Insert ns/op | Lookup-hit ns/op | Lookup-miss ns/op | Iter (µs) |
|---|---:|---:|---:|---:|---:|---:|
| `sorted_slice` | 0.17 MB | 1817.0 | 108 | 55 | 28 | 0 |
| `map` | 0.17 MB | 1834.0 | 208 | 26 | 42 | 21 |
| `skiplist_diy` | 0.19 MB | 1999.0 | 202 | 70 | 48 | 3 |

## N = 1000

| Mode | HeapAlloc | Bytes/key | Insert ns/op | Lookup-hit ns/op | Lookup-miss ns/op | Iter (µs) |
|---|---:|---:|---:|---:|---:|---:|
| `sorted_slice` | 0.21 MB | 217.9 | 120 | 67 | 74 | 0 |
| `map` | 0.24 MB | 256.1 | 143 | 14 | 14 | 175 |
| `skiplist_diy` | 0.34 MB | 361.6 | 130 | 107 | 102 | 13 |

## N = 10000

| Mode | HeapAlloc | Bytes/key | Insert ns/op | Lookup-hit ns/op | Lookup-miss ns/op | Iter (µs) |
|---|---:|---:|---:|---:|---:|---:|
| `sorted_slice` | 0.55 MB | 58.1 | 470 | 110 | 93 | 3 |
| `map` | 0.82 MB | 86.0 | 22 | 11 | 15 | 1686 |
| `skiplist_diy` | 1.81 MB | 190.0 | 219 | 214 | 172 | 638 |

## N = 100000

| Mode | HeapAlloc | Bytes/key | Insert ns/op | Lookup-hit ns/op | Lookup-miss ns/op | Iter (µs) |
|---|---:|---:|---:|---:|---:|---:|
| `sorted_slice` | 4.19 MB | 43.9 | 5697 | 277 | 133 | 27 |
| `map` | 5.99 MB | 62.8 | 23 | 9 | 23 | 13720 |
| `skiplist_diy` | 16.41 MB | 172.0 | 366 | 362 | 215 | 7422 |

