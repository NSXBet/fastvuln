---
title: Run the publisher
description: Build the database from OSV and publish it to a registry or bucket only your team can write.
group: How-to guides
order: 8
icon: cloud-upload
---

# Run the publisher

`fastvuln-build` turns the OSV dumps into a bundle and publishes it to a stream: an OCI registry tag or an S3 prefix. Two GitHub workflows in the repository run it. Running your own puts the trust boundary inside your organisation: you choose the ecosystems, the schedule and who can write.

## The two jobs

| Workflow | When | What it does |
|---|---|---|
| `Database - Full build` (`build.yml`) | daily, 03:00 UTC, and on demand | builds every shard from the OSV dumps, catches up with the change feed, compares with the live chain (drift), publishes |
| `Database - Delta build` (`delta.yml`) | every 10 minutes | fetches the live bundle, applies the OSV changes since its cursor, publishes if anything changed (only the files that changed are uploaded), else renews `verified_at` (at most every 5 minutes) |

Both share the `fastvuln-publish` concurrency group, so only one writes at a time.

The workflows run on GitHub-hosted `ubuntu-26.04` runners and pin every action by commit. Third-party actions come from the `nsx-actions` organisation, public mirrors at the same commits as upstream, because the NSXBet organisation only allows actions from its own organisations. In a fork, point the `uses:` lines at the upstream actions at the same commits.

## Where it publishes

The workflows pick the first that is configured:

| Stream | Repository variables | Notes |
|---|---|---|
| S3 | `FASTVULN_S3_BUCKET`, `FASTVULN_AWS_ROLE_ARN`, optionally `FASTVULN_S3_PREFIX` (`fastvuln/v3`), `AWS_REGION` | the pointer write is conditional (`If-Match`); enable versioning; never expire `blobs/` by age: a file that has not changed for months is still part of the live bundle |
| OCI registry | `FASTVULN_OCI_REPO`, e.g. `ghcr.io/your-org/fastvuln-bundle:current` | pushes with `GITHUB_TOKEN` (`packages: write`); a tag write is not conditional, so keep one writer; GHCR creates the package private |

Set `FASTVULN_ECOSYSTEMS` to every ecosystem your consumers install, e.g. `npm,PyPI,Go,Maven,NuGet`. The default is `npm,PyPI,Go,Packagist`.

Each file of the bundle is stored compressed with Zstandard. `fastvuln-build publish` has an encoder built in. Set `FASTVULN_ZSTD` to a command line, e.g. `zstd -19`, to compress with the `zstd` program on the runner instead: for npm, PyPI and Go a first sync then downloads 5.4 MB instead of 8.2 MB. `publish` decodes what the command wrote before it stores it.

## Guards to keep on

| Failure | Guard |
|---|---|
| a delta that would drop many advisories (a garbled upstream feed) | `apply-delta --max-shrink 0.02` refuses it |
| a full build from an incomplete dump | `publish --max-shrink 0.02` compares with the live bundle and refuses |
| an older bundle published over a newer one | `publish` refuses a cursor regression or a dropped shard |
| a delta bug that loses an advisory | the daily drift check compares a fresh full build with the live chain, publishes the full and fails the run |
| a half-written bundle | the bundle is written before the pointer, and checked by SHA-256 and size against it |
| the pipeline stops | `verified_at` stops moving, and consumers go stale |

`--force` skips the shrink and cursor checks and reuses no stored file: every file is compressed and uploaded again. It exists for a deliberate rollback; never put it in automation.

A publish reuses a stored file only after the stream confirms it still holds it (one HEAD per file). A file deleted under the stream, by a lifecycle rule or a registry clean-up, makes every sync that needs it fail, and the shrink check of `publish` with it; build a current bundle and run `publish --force` once: it uploads every file again.

## First run

1. Configure the stream variables above.
2. Dispatch `Database - Full build` once. It publishes the first pointer; until then `Database - Delta build` has nothing to apply to.
3. Point consumers at it: `fastvuln sync --oci ghcr.io/your-org/fastvuln-bundle:current`, or `FASTVULN_OCI_REPO`. Private registries take `FASTVULN_OCI_USERNAME` and `FASTVULN_OCI_PASSWORD`.
4. Alert when `verified_at` is older than about two hours.

After a change of bundle format, dispatch `Database - Full build` right away: `Database - Delta build` cannot read a live bundle in the old format and fails until a new full is published.

## Permissions

- The publisher: write on the stream, nothing else. On AWS, a GitHub OIDC role with `s3:GetObject` and `s3:PutObject` on the prefix.
- Consumers: read only (`s3:GetObject` on the prefix, or anonymous pull on a public package).

::: warning Gap
Bundles are not signed. A consumer trusts whoever can write the stream, so the write permission is the security boundary.
:::
