# ADR-0023: Index package names with a MARISA trie

**Status:** Proposed. Supersedes the index structure of
[ADR-0001](0001-fst-engine.md) and the MARISA entry of
[ADR-0007](0007-rejected-alternatives.md).

## Context

Each shard's `fst.bin` maps a package name to its row in `ranges.bin`. Until
bundle format 5 it was a [vellum](https://github.com/blevesearch/vellum) FST
whose value packed the row as `offset:40 | len:24`. The index is the largest
file a full sync downloads after `ranges.bin`. It is also the file that
changes at every daily full build and every compaction.

ADR-0007 rejected a MARISA trie because there was no Go implementation and
a cgo wrapper cost too much. That is no longer true:
[`github.com/NSXBet/fbr-collections/pkg/marisa`](https://github.com/NSXBet/fbr-collections/tree/main/pkg/marisa)
is pure Go, MIT, and checks its whole structure at `Load`.

## Decision

`fst.bin` holds a MARISA trie over the shard's package names, followed by a
table of row ends, by key ID:

```
u64 trie bytes | MARISA trie (padded to 8)
u64 rows | u64 width | anchors: u64 per 64 rows | packed: row end minus
the block's anchor, in width bits
```

The builder writes `ranges.bin` rows in key-ID order, so row `i` is
`ranges.bin[end(i-1):end(i)]`. The trie has one level
(`Options{Levels: 1, CacheDivisor: 16}`). A lookup then walks no nested trie,
and the larger transition cache buys back the speed of vellum.

The bundle format goes from 4 to 5. There is no reader for format 4: fastvuln
has no v1 yet, and every client re-downloads the stream after a bump anyway.
A client older than the stream fails closed: it gets `ErrNewerFormat` and
the message "update fastvuln". It never serves an answer from a format it
cannot read.

## Alternatives considered

Measured on the same machine and the same OSV mirror. The three ecosystems
are the ones production publishes. "Check" is the median ns per
`Engine.Check` over 408,292 npm queries, interleaved runs. "Open" is
`vulndb.OpenDir` on a synced npm + PyPI + Go database.

| Index | fst.bin, npm + PyPI + Go | zstd-19 | Check, npm median | Open |
|---|---|---|---|---|
| vellum FST (format 4) | 4.03 MB | 2.06 MB | 112–124 ns | 0.7 ms |
| MARISA, `Levels: 1`, default cache (1/256) | 2.37 MB | 1.44 MB | 145 ns (vellum 125 ns in that run) | |
| **MARISA, `Levels: 1, CacheDivisor: 16`** | **2.76 MB** | **1.64 MB** | **111–114 ns** | **6.6 ms** |

The Elias-Fano row was measured on all ten shards: it made `fst.bin`
11% smaller than MARISA with plain row ends, and a row read went from
7 ns to 26 ns.

- **Keep vellum.** It has no cost to switch, but the index stays the larger
  one.
- **Default MARISA options** (three levels) are smaller still. Each lookup
  then walks nested tries, at about 736 ns against 436 ns per npm lookup.
- **Elias-Fano for the row ends** (`pkg/eliasfano`) saves another 11% of
  `fst.bin`. Reading a row costs 26 ns instead of 7 ns. It was built and
  reverted: the saving does not pay for the CPU on every check.
- **The default cache (1/256)** is 0.4 MB smaller. Check is about 15%
  slower.

Answers are identical. A parity harness compared base and change on the
whole OSV mirror (10 ecosystems) and hashed the outputs:

- `Check` over 2.35M queries;
- `Lookup`, and every row of every shard after compaction;
- npm alias folding.

## Consequences

- A full download is 0.42 MB smaller for the three published ecosystems
  (zstd-19), about 8% of the stream. Clients collect it once a day, when
  `fst.bin` changes. On disk and in memory the index is 1.27 MB smaller.
- Check costs the same as with vellum.
- Opening the database is slower. `marisa.Load` checks the whole trie, so a
  damaged or hostile file is refused instead of giving wrong answers.
  Opening npm, PyPI and Go goes from 0.7 ms to 6.6 ms. One
  `fastvuln check` command goes from 15 ms to 23 ms, end to end. This
  matters only where a process opens the database per command, as the hook
  does. A long-running `Engine` pays it once. Row ends are checked when a
  row is read, not at open.
- Every client pinned to v0.1.x stops syncing once the stream is republished
  in format 5. After `DefaultMaxAge` it exits 2 until the pin is bumped.
  Release and republish follow [`docs/releasing.md`](../releasing.md): run the
  full build first, then release the client.
- vellum stays only in `bench/`, to compare against. `TestVellumOnlyInBench`
  keeps it there.
- `FuzzLoadPkgIndex` fuzzes the loader. `TestPkgIndexMatchesMap` checks the
  index against a map.
