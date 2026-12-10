# ADR-0010: S3 distribution — content-addressed bundles behind a conditional pointer

**Status:** Proposed (the blob layout, one tar per bundle, is replaced by [ADR-0016](0016-incremental-compressed-sync.md)) (code and tests in place; needs a bucket and two IAM roles)

Supersedes the production half of [ADR-0008](0008-gha-artifact-distribution.md)
(GH Releases).

## Context

The first consumer is a service running in a Kubernetes cluster, which
gates installs on the answer. That changes what distribution has to
guarantee:

- **A consumer never loads a half-written, older, or tampered bundle.** A
  false "not vulnerable" is the failure that matters; a stale or truncated
  index produces exactly that, silently.
- **Staleness is observable.** A consumer must be able to tell "OSV had
  nothing new" from "the pipeline stopped" — the shard cursors cannot: a quiet
  ecosystem's cursor stays days old legitimately.
- **Publishers cannot overwrite each other.** A daily full rebuild and the
  10-minute deltas both publish.
- **No public endpoint, no GitHub token in pods.** GH Releases needs the repo
  public or a token per pod; GH Actions artifacts are token-gated and expire.

## Decision

One S3 prefix per bundle stream:

```
<prefix>/bundles/<sha256>.tar   immutable, content-addressed
<prefix>/current.json           pointer: key, sha256, size, cursors, shards,
                                published_at, verified_at
```

- **Publish** (`fastvuln publish`, `bundlestore.Store.Publish`): the bundle must
  unpack with the same checks a consumer runs; it may not move any shard's
  cursor backwards nor drop a shard (`--force` for a deliberate rollback); the
  bundle object is written first, the pointer last, and the pointer write is
  conditional on the version read (`If-Match` / `If-None-Match: *`), so a
  racing publisher fails instead of overwriting.
- **No-op runs vouch** (`fastvuln verified`): a delta run that finds nothing
  new rewrites only `verified_at`, conditional on the bundle it started from.
  `now - verified_at` is the consumer's staleness bound.
- **Consume** (`bundlestore.Source`, an `fst.BundleSource`): each refresh is one
  conditional GET of `current.json` (304 → nothing); the bundle is downloaded
  only when the pointer names a different one, and checked against the
  pointer's sha256 and size before the engine sees it. The engine `Ack`s each
  fetch, so a bundle that downloads but fails to load is retried rather than
  remembered as current. `Engine.Snapshot()` reports `CheckedAt` (last
  successful refresh) and `VerifiedAt` (from the pointer).
- **Delta chain hygiene**: build-delta continues from the *live* bundle (not
  "the newest artifact"); build-full and build-delta share one concurrency
  group; `apply-delta` refuses a delta that shrinks a shard by more than 2%;
  build-full runs daily, catches up with the modified feed, compares itself
  advisory by advisory with the live chain (`fastvuln drift`), publishes, and
  fails the run if there was drift — so the chain self-heals within a day and
  the drift is reported.

## Alternatives considered

- **GH Releases** (ADR-0008's plan): public repo or token per pod; no
  conditional writes, so no protection against racing publishers; the
  manifest has to be re-downloaded every poll.
- **Overwriting one `bundle.tar` key**: a reader can see a new pointer before
  the new bytes, or (with no pointer) cannot verify what it read against
  anything; rollback means re-uploading.
- **Deltas shipped to pods** (ADR-0009's original shape): each pod replays the
  chain, so a delta bug runs in every pod instead of once in CI where the
  drift check can catch it. The worker applies deltas and publishes whole
  bundles; at tens of MB per bundle and a conditional GET per poll, pods
  download a bundle only when it changed.

## Consequences

- Needs, outside this repo: a bucket (versioning on, so an overwrite or
  delete is recoverable), a GitHub OIDC role with `s3:GetObject`/`s3:PutObject`
  on the prefix for this repo's workflows, and read-only `s3:GetObject` on the
  prefix for each consumer's IRSA role. Repo variables: `FASTVULN_S3_BUCKET`,
  `FASTVULN_AWS_ROLE_ARN`, optionally `FASTVULN_S3_PREFIX`, `AWS_REGION`,
  `FASTVULN_ECOSYSTEMS`. Without `FASTVULN_S3_BUCKET` the workflows stay on GH
  artifacts.
- Old bundles accumulate under `bundles/`. Do **not** put an age-based
  lifecycle rule on that prefix: an identical bundle is never re-written, so in
  a quiet stream the live bundle can be older than any expiry window, and
  expiring it leaves every restarting consumer with nothing to load. Prune
  with a job that keeps the key `current.json` names (and the last few, for
  rollback); with deltas every 10 minutes the growth is roughly 150 bundles a
  day.
- The pointer is the single source of "what is live": auditing a past answer
  means S3 object versions of `current.json`.
- Bundle authenticity rests on IAM (only the CI role can write the prefix). A
  detached signature checked by consumers would remove that dependency; not
  done yet.
