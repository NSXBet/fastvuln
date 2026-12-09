# ADR-0016: A stream stores each file of the bundle compressed, and a sync downloads only what changed

**Status:** Proposed

## Context

A stream (ADR-0010, ADR-0011) held one blob per bundle: the uncompressed tar,
23.8 MB for npm + PyPI. Every sync that found a new bundle downloaded all of
it. The publisher writes a new bundle on every delta tick, every 10 minutes
when OSV changed, so a machine that syncs once an hour paid 23.8 MB each time
although almost nothing in the bundle had changed.

What a delta changes was measured on the bundle format (ADR-0004, ADR-0012):

- A delta tick rewrites `<shard>/secondary.bin` of the shards it touched and
  `manifest.json` (cursors, the delta layer's hash). The five base files of
  every shard keep their bytes.
- A compaction (2,000 dirty packages in a shard) rebuilds that shard's base
  files. So does the daily full build.

The base files are nearly all of the bytes. A tar hides this: one byte
changed anywhere gives a new blob.

## Decision

**Layout.** A stream stores every file of the bundle as its own blob,
compressed, named by the sha256 of the compressed bytes. A file that is empty
(a shard without a delta layer) has no blob.

- S3: `blobs/<sha256>`, written with `If-None-Match: *`.
- OCI: one layer per file, media type
  `application/vnd.nsxbet.fastvuln.file.v1+zstd`, the file's path in the
  `org.opencontainers.image.title` annotation. The layers are there for the
  registry (it keeps what the manifest names) and for tools that inspect the
  image. A consumer reads the list from the pointer, not from the layers.

**Pointer, format 2.** The pointer lists the files:

```json
{
  "format_version": 2,
  "sha256": "<sha256 of manifest.json>",
  "size": 23748306,
  "files": [
    { "path": "manifest.json", "sha256": "…", "size": 2187,
      "blob": { "sha256": "…", "size": 928, "encoding": "zstd" } },
    { "path": "npm/fst.bin", "sha256": "…", "size": 3788564,
      "blob": { "sha256": "…", "size": 2074536, "encoding": "zstd" } }
  ]
}
```

`sha256` and `size` of a file are of its uncompressed bytes; `blob` names what
is stored.

**The bundle's identity is the sha256 of `manifest.json`.** The manifest holds
the sha256 of every shard file, so its hash covers the whole bundle. It
replaces the sha256 of the tar, which no longer exists in a stream. `verified
--sha256`, `state.json` and the rollback check use it. The bundle format stays
at version 4: the manifest, the files and the local directory did not change.
The tar is still what `build-full`, `apply-delta`, `fetch --out` and `publish
--in` read and write; `fetch` rebuilds it, byte for byte, from the files.

**Publish** splits the tar, and for each file reuses the blob of the live
pointer when the file's sha256 is the same and the backend confirms it still
holds that blob (one HEAD per reused file: `HeadObject` on S3, a blob HEAD on
a registry). Only the other files are compressed and uploaded. Each new blob
is decoded and compared with the file before it is stored. After a delta tick
that is two or three small uploads. A blob that went missing (a lifecycle
rule, a registry garbage collection) is uploaded again, so a publish heals a
stream whose pointer names a deleted blob; `publish --force` reuses no blob
at all. In the CLI, `publish` first downloads the live bundle for the shrink
check, which fails on the missing blob as every sync does: the publisher
sees the error and heals the stream with `publish --force` of a current
bundle (`fetch` cannot rebuild it). On S3 a publisher without `s3:ListBucket` gets 403, not 404,
for a missing key; it is read as "missing", which only costs an upload that is
create-only anyway.

**Sync** (`stream.Reader`, `localdb.InstallFiles`, `fst.WriteDir`):

1. Read the pointer. Check it before any download: format, every path is
   `manifest.json` or `<valid shard name>/<known file>`, no path twice, hashes
   are 64 hex digits, the manifest entry has the pointer's `sha256`, and the
   sums of the declared sizes (stored and unpacked) are under the limit
   (`Store.MaxBundleSize`, 2 GiB by default; the manifest alone 4 MiB).
2. Download the manifest and check it against `sha256`. From here the
   manifest decides what each file must hash to. A file the manifest names and
   the pointer does not is an error; a pointer entry whose hash differs from
   the manifest is an error.
3. Build a new data directory. For each file: if the manifest of the live
   database names the same sha256 for that path, hard-link the file (copy when
   the link fails) and **hash it again**. If the hash is wrong, or there is no
   such file, download the blob: at most `blob.size` bytes are read and hashed,
   the decoder writes at most `size` bytes, and the result must hash to what
   the manifest names.
4. Open the new directory once (every dictionary and FST loads), write
   `state.json`, replace `CURRENT`. As before (ADR-0013), nothing is swapped
   before this point, and a sync that stops anywhere leaves the old database
   live and no partial directory.

**Rollback guard per shard.** A sync from the origin the database came from
refuses (`ErrRollback`) a pointer whose `built_at` is older than the
installed one, as before, and now also a manifest that moves any shard's
cursor back or drops a shard the installed database has. A delta tick does
not advance `built_at`, so an older delta of the same full build passed the
first check; each shard's cursor (the newest OSV `modified` the shard
reflects) moves with every tick, and a publish already refuses to move it
back without `--force`, so on an honest stream it never goes back. The
check runs on the downloaded manifest against the live database's manifest,
before any other file is reused or downloaded. `sync --force` skips it, as
it skips the `built_at` check: the way to install an older database on
purpose. A database from another origin is replaced without either check.

**Reused files are verified, not trusted.** A lookup only checks file sizes
when it opens the database, so a file damaged on disk would otherwise be
carried into every later database. The cost is small: a sync after a delta,
which hashes all 23.7 MB of reused files, takes 11 ms in all in the
measurement below. A file that fails is downloaded instead, so a damaged database repairs itself on the next sync that
installs. `sync --force` reuses nothing. A hard link shares the bytes with the
directory being replaced: the two directories cost the disk one copy, and
neither is written to again (files are created with `O_EXCL` and never
modified).

**Compression: Zstandard.** Measured on the eleven files of a real npm + PyPI
bundle (23,747,984 bytes; Go 1.25, one core):

| Encoder | Stored | Compress | Decompress |
|---|---:|---:|---:|
| none (the tar before this ADR) | 23,757,312 | | |
| gzip -6 (standard library) | 8,672,062 | | |
| gzip -9 (standard library) | 8,656,485 | 871 ms | 80 ms |
| zstd, `klauspost/compress`, best level | 7,897,824 | 1,036 ms | 40 ms |
| zstd 1.6.0 command, `-15` | 7,488,518 | | |
| zstd 1.6.0 command, `-19` | 5,140,793 | 3,147 ms | 40 ms |
| zstd 1.6.0 command, `--ultra -22` | 5,140,699 | | |
| xz -9 | 4,462,504 | | |

The Go encoder has no optimal parser, which is where levels 16 and up get
their ratio. So the choice is the format, not one encoder:

- Consumers decode with `github.com/klauspost/compress/zstd`: pure Go, no cgo,
  twice as fast as gzip. The module was already in the CLI's build (through
  the lockfile extractors). It adds 242 kB to the CLI (13,938,980 →
  14,180,644 bytes, stripped) and 246 kB to a program that embeds the SDK.
  The dependency test (ADR-0014) allows it.
- `fastvuln-build publish` compresses with the same library by default: 7.90
  MB, 9% under gzip.
- `fastvuln-build publish --zstd "zstd -19"` (or `$FASTVULN_ZSTD`) pipes each
  file through a Zstandard command instead: 5.14 MB, 41% under gzip. Publish
  decodes what the command returned before storing it. The decoder accepts a
  window of up to 32 MiB.

gzip would have cost no dependency, but it stops at 8.66 MB and decodes at
half the speed. xz is smaller still; it was measured for scale and not
pursued, since it is not in the standard library either and no other part of
the build uses it.

**Format compatibility.** There is no installed base to migrate, but the two
directions fail with a message that says what to do:

- An older `fastvuln` on a format 2 stream reads the pointer (the OCI config
  media type is unchanged for this reason) and stops with *pointer format is
  newer than this build reads (update fastvuln): current.json format 2, this
  build reads ≤ 1*.
- This `fastvuln` on a format 1 stream stops with *published in an older
  format than this build reads (publish it again with this version of
  fastvuln-build)*. `publish` replaces a format 1 pointer; the regression
  check still applies, the shrink check is skipped with a warning. The build
  workflow treats that fetch error as "nothing to compare" and publishes.

## Measured

`packages/fastvuln/bench/cmd/syncbytes`, real publisher and real sync over a
counting stream, on the bundle above. The delta is a real one
(`fastvuln-build apply-delta` against OSV: one advisory, one npm package).

| | Before | After, built-in encoder | After, `zstd -19` |
|---|---:|---:|---:|
| First sync | 23,757,312 B | 7,897,852 B (11 files) | 5,139,997 B |
| Sync after the delta | 23,757,312 B | 1,193 B (2 files, 11 reused) | 1,164 B |
| Publisher upload for the delta | 23,758,336 B | 1,193 B | 1,164 B |

A delta that adds an advisory to N packages of each shard: N = 5 downloads
1,729 B, N = 50 10.3 kB, N = 500 124.1 kB. The pointer is 4.4 kB for this
bundle of 13 files; a sync reads it only when it changed.

With Go added (24,440,894 B): a first sync downloads 8,193,624 B (5,397,795 B
with `zstd -19`). A sync from the npm + PyPI chain above to that full build,
made an hour later, downloads 4,404,872 B: PyPI had not changed, the full
build wrote the same bytes for it, and its files were reused. All the tables
are in [benchmarks](../benchmarks.md#what-a-sync-downloads-adr-0016).

## Alternatives considered

- **Compress the tar as one blob.** 5 to 8 MB instead of 24 on every sync,
  and nothing else changes. A sync after a delta would still be four thousand
  times larger than it needs to be.
- **Binary patches between bundles** (bsdiff, zstd `--patch-from`). Smaller
  after a compaction, but the publisher must keep patches from every bundle a
  consumer may hold, and a consumer applies them in a chain. Per-file blobs
  need no history: any old database reuses whatever still matches.
- **Ship OSV deltas and apply them on the consumer.** Moves the builder into
  every client, and two clients can then disagree on the result. The bundle
  stays the only thing a consumer trusts.
- **Read the file list from the OCI manifest's layers** instead of the
  pointer. It would make the registry format the consumer's format and leave
  S3 with a second one. One pointer, two backends that only store blobs.
- **Trust the previous directory's manifest for reused files.** Saves a few
  milliseconds and keeps a corrupted file forever.

## Consequences

- A sync after a delta tick moves about a kilobyte instead of 24 MB, and a
  publisher uploads the same. `fastvuln sync` prints what it downloaded, the
  sync event records `bytes`, `files` and `reused`, and `fastvuln stats`
  sums them.
- A compaction or the daily full build changes the base files of the shards
  that had changes, and every machine downloads those again: 4.4 MB in the
  measurement above, about once a day. A shard nothing touched keeps its
  blobs, because the build writes the same bytes for the same input. Merging
  less often than daily, so the base moves less, is a publisher policy this
  ADR does not change.
- S3: blobs are immutable and shared between bundles. Do not expire
  `blobs/` by age; a blob may be years old and still part of the live bundle.
  Objects under the old `bundles/` prefix are no longer read and can be
  deleted.
- A stream published before this change must be published again by a full
  build. Until then delta runs fail at `fetch` and consumers on this version
  fail with the message above; consumers keep the database they have.
- An engine in memory (`stream.Source`, ADR-0010's pods) still loads the whole
  bundle when it changes: it now downloads the compressed files, not only the
  changed ones. It has no directory to reuse from. It loads the shards
  straight from the downloaded files (`fst.FilesSource`), not from a tar
  joined from them and read back: a load holds one copy of the bundle, not
  three (`BenchmarkSourceLoad`: 21.9 MB allocated for a 1.7 MB bundle
  before, 6.3 MB after, 4.5 MB of them the decoder's).
- `sync --from osv` is unchanged: it builds a bundle and installs it. Its
  bundle sha256 is still that of the tar it built.
- The pure-Go encoder leaves a third of the possible saving unused. The
  5.14 MB figure needs a `zstd` binary on the publisher (`FASTVULN_ZSTD`).
- A stream that replays an older delta of the same full build is refused by
  the per-shard cursor check. A publisher that rolls back on purpose
  (`publish --force`) is refused by every consumer of the stream until it
  runs `sync --force`, as for an older full build.
