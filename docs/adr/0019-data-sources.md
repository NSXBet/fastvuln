# ADR-0019: One local database per advisory source

**Status:** Proposed

## Context

OSV supplies the default advisory database through the bundle stream.
Other sources can cover packages or malware that OSV does not, and their
terms may permit local use without permitting redistribution. The local
database already separates stream names under the cache root (ADR-0013).

## Decision

- The SDK's `datasource` package names each source and carries its
  redistribution policy and a licence or terms note. The stable name is
  the directory name under the cache root. A local feed accepts the
  previous validator, such as an ETag, and returns either not modified or
  a body with the next validator. Validators are scoped to the exact
  resource URL. The HTTP adapter refuses cross-origin redirects and
  sends no conditional header when following a same-origin redirect.
- A feed decodes records with ecosystem, package name, kind
  (vulnerability or malware) and advisory ID. The builder normalizes
  valid package names exactly as the engine does. Feed versions must
  follow the ecosystem's syntax; OSV retains its own tolerant parsing.
  An exact version becomes a
  point, all versions become an unbounded range, and feeds can also
  describe bounded intervals.
- The SDK builds one FST shard per ecosystem with the OSV builder's FST
  primitives and uses the same bundle format and atomic local install.
  Each feed database's `state.json` stores its resource URL hash, validator,
  body digest, build and decoder revision, fetch and verification times,
  record counts and last error. A revision change requires an unconditional
  fetch and a rebuild, even for an identical body. A not-modified response
  advances verification only if the installed database opens and its files
  match the manifest hashes. Otherwise the client refetches unconditionally.
  An identical body at the same revision advances both times and updates
  the validator without rebuilding if the snapshot passes those same
  checks. When a response omits a validator, the body digest still avoids
  redundant builds.
- Sync refuses to replace a database of another source or one whose
  installed state cannot be read unless the caller explicitly opts in
  with `--replace-source` or the SDK equivalent.
- A local feed is limited to 64 MiB of response data and 500,000 records (raised from 16 MiB and 100,000 in 2026-12, when the Aikido pair outgrew them).
  The builder rejects empty feeds and bounds package names, version
  strings, records per package and distinct IDs per package. Empty
  intervals are rejected before counting records. After the
  first accepted count, each ecosystem's new and previous counts of
  distinct normalized package and version targets may differ by at most
  a factor of two by default. Removing or adding an ecosystem fails this
  comparison. Changing URLs or origins does not reset installed counts.
  For older feeds, the client recovers distinct counts from the installed
  FST rather than using the previous raw row count. If that baseline is
  unreadable, sync warns and installs a fresh validated feed without
  comparing it against the corrupt snapshot.
  SDK callers can set a different factor. Rejected updates
  keep the last good database and validator live.
- ADR-0003 is amended. OSV is the default source, not the only one.
  The stream publisher requires the OSV source name and the OSV build
  marker on every shard. Local feed builds do not set that marker.
  Neither a missing marker nor a mixed bundle is publishable, even with
  force. These markers prevent accidental publication of normal local
  builds. They identify the builder path, not the data origin.
  `build-full --base-url` can mark a custom dump, and editing the
  manifest can also forge the marker. Sync still reads unmarked bundles
  and treats legacy bundles that omit the source name as OSV. Publishing
  an older unmarked bundle requires a fresh OSV build.

## Alternatives considered

- **Merge feeds into the OSV bundle.** This can redistribute data without
  permission and couples the freshness and failure of unrelated feeds.
- **Use a separate local engine.** A second format would duplicate version
  matching and install behavior for the same package records.

## Consequences

- An SDK integration can add a feed by implementing its fetch and decode
  methods without changing the FST engine. A test-only JSON feed exercises
  the SDK path with an ETag and a not-modified response.
- Each installed database can be checked separately. Combining results
  across databases and adding a production feed are separate decisions.

## Aikido and the check path

The CLI enables the Aikido npm and PyPI feeds by default.
`FASTVULN_SOURCES=osv` disables them. Both resources share the `aikido`
database slot and commit together. Each URL keeps its own validator,
digest and dropped-row count. A 304 only renews a verified, matching
pair. If one file changes, the other can be refetched unconditionally
so neither raw body needs to be kept on disk. Only `MALWARE` rows
enter the index. Wildcards cover all known exact releases for drift
comparison. Updates may add at most 50 wildcard blocks relative to a
verified installed snapshot. Without a verified baseline, the pair's
64 MiB and 500,000-row limits bound the first install, since each
wildcard block requires a row and there is no prior coverage to compare.

OSV remains mandatory. A verified optional snapshot can contribute
positives when stale or after refresh failure, but cannot satisfy OSV
coverage. Aikido matches remain separate from OSV findings for the
same package and version and use the fixed ID `AIKIDO-MALWARE`. These
findings fit in the existing v1 JSON fields. The stream rejects local
feed bundles, and the GitHub Action caches only the OSV slot.
