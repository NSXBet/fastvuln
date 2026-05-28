# ADR-0008: GH Actions artifact for the POC, GH Releases for production

**Status:** Accepted

## Context

The orc produces snapshots; pods consume them. Where do snapshots live?

Constraints:

- Default path must work for OSS users with **zero infra setup**.
- Public consumption (no auth for read).
- Versioned, so we can roll back.
- Plays nicely with other backends (S3, GCS, R2, HTTP) without forking.

## Decision

- **POC**: publish to **GitHub Actions artifacts** of the build workflow.
  Both `build-fst-full` (weekly + manual) and `build-fst-delta` (hourly)
  push to the same artifact name `fastvuln-fst-bundle`.
- **Production**: move to **GitHub Releases** (one rolling release `current`,
  files uploaded with `--clobber`) once the consumer surface is stable.
- Storage is abstracted behind a `SnapshotStore` interface so S3, GCS, R2,
  or any HTTP target works without code changes.

## Why GH Actions artifacts for the POC

- Tied to the build workflow run — no separate release infra.
- Free, no setup.
- Good enough to validate the orc + pod surface end-to-end.

## Why move off artifacts for production

GH Actions artifacts are:

- **Ephemeral** — 90-day default retention.
- **Not stable URLs** — tied to workflow run ID.
- **Auth-gated** — requires a GitHub token to download.
- **Not CDN-cached** — every pod-pull hits GitHub.

These are fine for CI debugging, fatal for a public distribution path.

## Why GH Releases for production

- Free for public repos, no infra to maintain.
- CDN-backed (GitHub's CDN serves release assets globally).
- Public access — pods need no auth.
- Versioned — git tag = snapshot version, full history retained.
- Discoverable — `gh release view current` shows what's published.

Drawback: GH Releases doesn't honor `If-None-Match` on assets (returns 200
always). Workaround: pods compare the manifest's `generated_at` field
instead of relying on ETag. The manifest itself is ~5 KB, so always
downloading it is negligible.

## Alternatives considered

- **Public S3 bucket** — works, but requires the project to own AWS infra.
  Available as a backend.
- **OCI registry (e.g. GHCR)** — works for the bundle but no native delta
  story.
- **Bare HTTP static hosting** — fine, but no built-in versioning.

All three are kept as `SnapshotStore` adapters so internal users with
existing infra can plug them in.

## Consequences

- The POC's workflows match the storage choice exactly:
  `.github/workflows/build-fst.yml` + `.github/workflows/delta-fst.yml` both
  push to artifact `fastvuln-fst-bundle`.
- The migration to Releases happens once on the orc side; pod consumers
  switch their `SnapshotStore` config.
