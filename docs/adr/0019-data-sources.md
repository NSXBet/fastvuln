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
  a body with the next validator.
- A feed decodes records with ecosystem, package name, kind
  (vulnerability or malware) and advisory ID. The builder normalizes
  package names exactly as the engine does. An exact version becomes a
  point, all versions become an unbounded range, and feeds can also
  describe bounded intervals.
- The SDK builds one FST shard per ecosystem with the OSV builder's FST
  primitives and uses the same bundle format and atomic local install.
  Each feed database's `state.json` stores its validator, fetch time,
  verification time, record count and last error. A not-modified response
  advances verification without changing the database or its fetch time.
- A local feed is limited to 16 MiB of response data and 100,000 records.
  An empty feed is rejected. After the first install, the larger of the
  new and previous counts may be at most twice the smaller by default.
  SDK callers can set a different factor. Rejected updates keep the
  last good database and validator live.
- ADR-0003 is amended. OSV is the default source, not the only one.
  Its redistribution is permitted and its OCI/S3 stream sync is
  unchanged. The publisher accepts only sources with an approved
  redistribution policy. An unnamed bundle retains its legacy OSV
  interpretation. Force does not override the policy.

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
