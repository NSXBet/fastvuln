# ADR-0013: The local database behind `fastvuln sync`

**Status:** Proposed

## Context

The consumers in ADR-0012 (the CLI's `check` and `scan`, the Bun install
scanner) run as short-lived processes on developer machines and CI runners,
often offline, many times a day. The engine so far opened a bundle by
reading its tar into the heap and parsing every file on each start, and
refreshed it in-process: right for a long-running service, wrong for a
process that answers one batch and exits. They need the database already on
disk, cheap to open, never half-updated, and a sync that does not poll the
registry on every install.

## Decision

- **One directory per stream** under `$FASTVULN_CACHE_DIR`, else the user
  cache directory (`~/.cache/fastvuln` on Linux, `~/Library/Caches` on macOS,
  `%LocalAppData%` on Windows), named after the stream (`osv`).
- **The bundle is stored unpacked**: `manifest.json` and
  `<shard>/<file>` (`fst.WriteBundleDir`). Every file is verified against the
  manifest's sha256 when written; the manifest is written last.
- **Lookups map the files** (`fst.OpenDir`, mmap): opening costs the manifest
  and the dictionaries' anchors, and the OS pages in what lookups touch. On
  open only the sizes are checked against the manifest (a truncated file
  fails); `sync --verify` re-hashes everything.
- **Atomic swap.** A sync writes a complete new data directory
  `db-<sha>-<n>-<random>/` next to the live one, then replaces the `CURRENT` file (the
  live directory's name) with a rename. Readers resolve `CURRENT` once, so they
  see the old database or the new one, never a mix; a sync killed at any point
  leaves the old one live. A file rather than a symlink, because Windows
  symlinks need a privilege. Replaced directories are removed ten minutes
  after they were replaced (not after they were written), so a process that
  resolved `CURRENT` just before the swap can still open it; on POSIX a mapped
  file outlives its removal. Two syncs racing each write their own directory;
  the last swap wins.
- **State next to the data** (`state.json` in the data directory): origin,
  bundle sha256, pointer version, `built_at`, `verified_at` (copied from the
  stream pointer: the freshness every answer carries), and `checked_at` (the
  last time a sync reached the origin).
- **Sync is conditional and rate-limited.** Within `--min-interval` (1 h) of
  `checked_at` it does not touch the network. After that it reads the
  pointer conditionally (one HEAD on a registry): unchanged updates
  `checked_at` only; the same bundle with a newer `verified_at` updates the
  state without downloading; a new bundle is downloaded, verified and
  swapped in. A database from another origin is replaced, never trusted.
  `--min-interval 0` always reads the pointer.
- **A failed sync keeps the database** and records `failed_at` and
  `last_error` in its state; for 5 minutes (or `--min-interval`, if shorter)
  the next sync fails at once without touching the network, so a registry
  answering 429 is not polled by every install. `--force` retries at once,
  and a successful sync clears both fields. It says how old the database is; `check`
  decides from `verified_at` whether that is still acceptable (ADR-0012).
- **`sync --from-osv`** builds the database from the public OSV dumps with
  the same code as `build-full`, for machines that cannot reach the stream.
  Its `verified_at` is when the build started.

## Alternatives considered

- **Keep the tar and open it in the heap** (the service path). Every
  invocation would read and hash the whole bundle and hold it in the heap
  (measured in `docs/benchmarks.md`).
- **A symlink `current -> db-…`.** Atomic on POSIX, but needs Developer Mode
  or admin on Windows.
- **SQLite or another embedded store.** A second format next to the FST the
  engine already reads well; the bundle files are the database.
- **Sync on every invocation.** One HEAD per `bun install` per machine is
  what hits a registry's anonymous rate limit; an hour of staleness on top of
  the publisher's cadence is well inside any useful max age.

## Consequences

- `check` and `scan` open in milliseconds and use the page cache, not the
  heap, for the index.
- `fst.Engine` has a second mode, opened from a directory with no refresh;
  its `Close` unmaps the files, so no lookup may run after it.
- The cache directory needs a few times the bundle size while a sync swaps
  (old and new directory, briefly the download in memory).

## Amendment: the consumer CLI syncs from OCI only

The plan had `fastvuln sync` read the stream from OCI or S3. The consumer
binary links no AWS SDK: it is the binary every developer machine and CI
runner downloads, the public stream is GHCR, and the AWS SDK made it a
third bigger (16.2 MB without it, 21.5 MB with it, unstripped). Reading an
S3 stream stays possible from Go, through the SDK
(`fastvuln.SyncOptions.Store` with `stream/s3`), and the publisher binary
`fastvuln-build` keeps both backends. A team that keeps an internal S3
stream and needs the CLI can build its own from the SDK, or put the bundle
behind an OCI registry.
