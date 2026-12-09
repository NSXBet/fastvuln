# ADR-0011: OCI registry (GHCR) as the public bundle stream

**Status:** Proposed (the single bundle layer is replaced by one layer per file, [ADR-0016](0016-incremental-compressed-sync.md))

Complements [ADR-0010](0010-s3-distribution.md): same pointer, same publish
rules, a second backend. Revisits the GH Releases half of
[ADR-0008](0008-gha-artifact-distribution.md), which ADR-0010 had replaced.

## Context

The repository is going public, and with it the bundle: anyone should be able
to run a consumer, the local CLI included, without an AWS account, a bucket,
or a GitHub token. ADR-0010's S3 stream needs all three on the consumer side
(an IRSA role or AWS credentials) and a bucket plus two IAM roles on ours,
none of which an open-source user has.

What a distribution path has to guarantee did not change (ADR-0010):

- a consumer never loads a half-written, older or tampered bundle;
- staleness is observable (`verified_at`);
- publishers cannot overwrite each other.

## Decision

Bundles can be published to an OCI registry. A stream is one repository tag,
e.g. `ghcr.io/nsxbet/fastvuln-bundle:current`:

```
tag current → OCI image manifest
                config  application/vnd.nsxbet.fastvuln.pointer.v1+json   the pointer (current.json)
                layer   application/vnd.nsxbet.fastvuln.bundle.v1.tar     the bundle; digest = its sha256
```

- **One store, two backends.** `stream` holds the pointer, the
  publish rules (bundle must unpack, no cursor regression, no dropped shard,
  shrink check in the CLI), `Verified`, `Download` and the engine's `Source`.
  `stream/s3` and `stream/oci` implement its `Backend`
  interface, and both pass the same conformance suite
  (`stream/streamtest`) against fakes in `mise run test` and
  against LocalStack and a real `registry:3` in CI.
- **Pointer version = manifest digest.** A consumer refresh is one `HEAD` of
  the tag (the registry's `Docker-Content-Digest`); equal digest means "not
  modified". The pointer and bundle are then read **by digest**, so what is
  returned always matches the version reported, and both are checked against
  their digests.
- **Bundles are content-addressed blobs.** The registry never overwrites
  them; `PutBundle` skips the upload when the blob exists. A no-op run
  (`verified`) pushes only a new config (~1 KB) and manifest.
- **Selection.** The CLI uses the registry when `--oci` /
  `$FASTVULN_OCI_REPO` is set, S3 otherwise. The workflows publish to S3 when
  the `FASTVULN_S3_BUCKET` variable exists, else to the registry when
  `FASTVULN_OCI_REPO` exists, else as a GH Actions artifact. In Actions the
  push authenticates with `GITHUB_TOKEN` (`packages: write`); a public
  package is read anonymously.
- **No client library.** The registry API subset is small (blob
  HEAD/GET/upload, manifest HEAD/GET/PUT, bearer-token auth), so `stream/oci`
  speaks it over `net/http`: no new module dependency in a binary that
  consumers run.

## The one weaker guarantee

Registries have no conditional manifest write: there is no `If-Match` on a
tag. `PutPointer` re-reads the tag immediately before the `PUT` and returns
`ErrConcurrentPublish` if it moved, which catches every race except two
publishers inside that window. In S3 the conditional write makes this
atomic; here the workflows' shared `fastvuln-publish` concurrency group is
what keeps two publishers out of the window, and the daily drift check would
surface a lost delta. Acceptable for one repository's workflows publishing;
not for several independent publishers on one tag — give each source its own
stream (tag or repository) instead.

## Alternatives considered

- **GH Releases** (ADR-0008's plan). Public and CDN-backed, but
  `gh release upload --clobber` deletes the asset before uploading the new
  one, so a reader can find nothing mid-publish; no conditional writes; no
  ETag on assets, so every poll downloads the manifest.
- **GH Actions artifacts.** Need a token even on a public repository, expire
  (90 days by default), and have no stable URL. Kept only as the zero-setup
  fallback for the workflows.
- **oras-go as the registry client.** Correct and maintained, but pulls
  several modules into the consumer binary for six requests; the conformance
  suite against a real registry is the check that the hand-written client is
  right.
- **S3 only, made public.** Needs a public bucket and someone to pay its
  egress; GHCR serves public packages free.

## Consequences

- A public consumer needs only the image reference:
  `oci.Parse("ghcr.io/nsxbet/fastvuln-bundle:current")`.
- GHCR creates the package private on first push. Make it public in the
  package settings once the repository is public; the manifest's
  `org.opencontainers.image.source` annotation links it to the repository.
- Old manifests and configs accumulate as untagged versions, one per pointer
  write. A no-op run renews `verified_at` only when it is more than an hour
  old (`verified --min-interval`, `Store.VerifyEvery`), so the 10-minute delta
  cadence writes about 24 versions a day plus one per real change, instead of
  ~144. Freshness is judged in hours, so an hour of granularity loses
  nothing. Prune untagged versions with a scheduled job, keeping the tagged
  one; GHCR keeps blobs a tagged manifest references.
- Anonymous pulls can be rate-limited per IP (GHCR does not publish its
  limits; Trivy's database, distributed the same way, hit `TOOMANYREQUESTS`
  in 2024 and added mirrors). The client retries a 429 or 503 up to three
  times, honouring `Retry-After` (capped at 30 s), and the CLI's `sync` skips
  the network entirely when it reached the origin less than an hour ago
  (ADR-0013). Many pods behind one NAT polling every minute should
  authenticate, or use the S3 stream — which is why ADR-0010 stays the choice
  for an internal consumer with its own infrastructure. A second stream on
  another registry or a public bucket, behind the same `stream`, is the
  fallback if volume ever requires it.
- Bundle authenticity rests on who can push the package (the repository's
  workflows). A signature checked by consumers (e.g. cosign on the manifest)
  would remove that dependency; not done yet.
