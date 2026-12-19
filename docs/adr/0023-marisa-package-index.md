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
is pure Go, MIT, and checks the structure of a trie at `Load`.

## Decision

`fst.bin` holds a MARISA trie over the shard's package names, followed by a
table of row ends, by key ID:

```
u64 trie bytes | MARISA trie (padded to 8)
u64 rows | u64 width | anchors: u64 per 64 rows | packed: row end minus
the block's anchor, in width bits, little-endian u64 words filled from the
low bit, (rows*width+63)/64 + 1 words
```

All integers are little-endian. The anchor of a block is the end of the
row before it, 0 for the first block. The builder writes `ranges.bin` rows in
key-ID order, so row `i` is `ranges.bin[end(i-1):end(i)]`, with
`end(-1) = 0`, and the last row ends at the end of `ranges.bin`. The trie has one level
(`Options{Levels: 1, CacheDivisor: 16}`). A lookup then walks no nested trie,
and the larger transition cache buys back the speed of vellum.

The bundle format goes from 4 to 5. There is no reader for format 4: fastvuln
has no v1 yet, and every client re-downloads the stream after a bump anyway.
The clients released so far (v0.1.0, v0.1.1) fail closed on a format 5
stream: their sync stops with `bundle: format version 5, want 4`. They keep
answering from their format 4 database until it is older than
`DefaultMaxAge`, then exit 2. From this format on, a client older than its
stream gets `ErrNewerFormat`, whose message says to update fastvuln.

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

"Open" excludes the delta layer: on a database with a large
`secondary.bin`, decoding it dominates the open time in both formats.

- **Keep vellum.** It has no cost to switch, but the index stays the larger
  one.
- **Default MARISA options** (three levels) are smaller still. Each lookup
  then walks nested tries, at about 736 ns against 436 ns per npm lookup.
- **Elias-Fano for the row ends** (`pkg/eliasfano`), measured on all ten
  shards, saves another 11% of `fst.bin`. Reading a row costs 26 ns instead of 7 ns. It was built and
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
- Opening the database is slower. `marisa.Load` checks that the trie is
  walkable: no query on a trie it accepts panics or loops. It does not
  check that the bytes are the published ones. A bit flipped in a label, a
  tail string or a row end can still load and answer "not vulnerable" for a
  vulnerable package. In a review, 76 of 200 random single-bit flips of
  npm's `fst.bin` were refused, and most of the rest answered wrong without
  a warning. vellum refused none of 200 and answered wrong on 191. Only a
  hash of the files catches that; `fastvuln sync --verify` checks them.
  Opening npm, PyPI and Go goes from 0.7 ms to 6.6 ms. One
  `fastvuln check` command goes from 15 ms to 23 ms, end to end. This
  matters only where a process opens the database per command, as the hook
  does. A long-running `Engine` pays it once. Row ends are checked when a
  row is read, not at open. A later change can hash `fst.bin` against the
  manifest at open and then load the trie without the structural check: in
  the review that measured 2.7 ms for the three shards, and it would catch
  every flipped bit in `fst.bin`. It needs an unchecked load in marisa.
- Every client pinned to v0.1.x stops syncing once the stream is republished
  in format 5. After `DefaultMaxAge` it exits 2 until the pin is bumped.
  Merging this change is itself the breaking event: from then on
  `delta.yml` cannot read the live stream until a full build publishes
  format 5. Follow "Bumping the bundle format" in
  [`docs/releasing.md`](../releasing.md).
- vellum stays only in `bench/`, to compare against. `TestVellumOnlyInBench`
  keeps it there.
- `FuzzLoadPkgIndex` fuzzes the loader. `TestPkgIndexMatchesMap` checks the
  index against a map. Its first find, a duplicate key, and a council review
  led to the fixes in marisa v0.1.1 to v0.1.3.
