# Releasing

## First publication

Budget about an hour of owner time once the accounts and approvals are in
place. Job queues, the full build (45-minute timeout), and DNS can extend
elapsed time. Stop at a failed check unless an expected result is listed.
Use Bash in a clean checkout with the pinned tools, `gh`, Gitleaks, ORAS
and owner credentials.

**Release order.** Merge the release PR and tag locally in step 3. Push the
tags in step 5. The release job adds `--provenance` to `npm publish` only
when the repository is public, because npm requires a public source
repository for it; from a private repository the packages go out without it.
Preflight Pages in step 4 if the plan supports it for private repositories.
The release workflow, live sync, package installs and Pages deployment
below are owner checks. They have not been run against a release.
[Npm provenance requirements](https://docs.npmjs.com/generating-provenance-statements/)

### 1. Settle the prerequisites

- **npm names.** Confirm publishing rights in the npm org for `@nsxbet` and the first publisher for `fastvuln`. The names are in `packages/cli-npm/scripts/build.ts` and the scope is also in `packages/cli-npm/bin/fastvuln.cjs`.
- **npm token.** In Settings → Secrets and variables → Actions → Secrets, `NPM_PUBLIC_TOKEN` must be a granular token with direct publish and bypass-2FA access to all seven packages. Select the package and scope permissions in npm, not just organization administration. Set on 2026-12-10.
- **Docs address.** In Actions → Variables, leave `DOCS_BASE` and `DOCS_DOMAIN` unset for `https://nsxbet.github.io/fastvuln/`, or set `DOCS_BASE=/` and `DOCS_DOMAIN` to the verified hostname. See [Publishing the documentation site](#publishing-the-documentation-site).
- **Compression.** In Actions → Variables, leave `FASTVULN_ZSTD` unset for the built-in encoder. Set it to `zstd -19` only after `zstd --version` succeeds on the publisher's runner.
- **GHCR.** In Actions → Variables, `FASTVULN_OCI_REPO` must be `ghcr.io/nsxbet/fastvuln-bundle` (set on 2026-12-10) and `FASTVULN_S3_BUCKET` unset. In the package's settings, grant this repository Actions write access and confirm public visibility is approved. Make it public in step 2 if needed.
- **Release PRs.** Turn on Settings → Actions → General → "Allow GitHub Actions to create and approve pull requests". release-please opens its PR with `GITHUB_TOKEN`.
- **Copyright.** Confirm the holder in `LICENSE` (`Copyright (c) 2026 NSXBet`). Correct it through a reviewed PR if needed.

Dependabot alerts from `packages/fastvuln/bench/compare/corpus/` were
dismissed as not used on 2026-12-10: the corpus is vulnerable on purpose and
never installed. Dismiss new ones the same way.

```sh
repo=NSXBet/fastvuln
registry=https://registry.npmjs.org
npm view fastvuln version --registry="$registry"
npm view @nsxbet/playwright-orchestrator version --registry="$registry"
for p in @nsxbet/fastvuln-{linux,darwin,win32}-{x64,arm64}; do
  npm view "$p" version --registry="$registry"
done
gh secret list -R "$repo"
gh variable list -R "$repo"
gh api "repos/$repo/actions/permissions/workflow"
```

On 2026-12-09 the seven target names all returned E404 on the public
registry. The scoped lookup of an existing public package returned a version,
so `@nsxbet` already exists. This is a point-in-time check, not a reservation
or proof of publish access. Resolve a collision before continuing. Secret
names prove presence, not validity. Check [npm token rules](https://docs.npmjs.com/about-access-tokens/) before tagging. npm lists January 2027 for ending direct granular-token publishes. If it no longer accepts the bootstrap token, stop and update the release workflow for npm staging. The workflow permissions call must show `can_approve_pull_request_reviews: true`. If setup is wrong,
restore the saved variable values, revoke or replace the affected token and
remove its secret if it is no longer used. Do not make a GHCR package public
until its retained versions are cleared for publication. GitHub cannot make it
private again. [GHCR package visibility](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)

### 2. Republish the database stream

Run `Database - Full build` from `main` **before releasing an updated client**.
[ADR-0016](adr/0016-incremental-compressed-sync.md) changes the
pointer from format 1 to 2. Old clients cannot read format 2, new clients
cannot read format 1, and a delta cannot do the migration. Tell anyone using
pre-release builds to keep their cached database until they can update.
A first `Database - Full build` was dispatched on this repository on 2026-12-10; check
its summary as below before dispatching another. Record the old OCI manifest digest if `current` already exists, using ORAS
with authorized package access. A 404 only means there is no rollback
target if the owner confirms that no prior stream exists.

```sh
stream=ghcr.io/nsxbet/fastvuln-bundle
prior=$(oras resolve "$stream:current")
gh workflow run build.yml --ref main -R "$repo"
gh run list -w build.yml -b main -e workflow_dispatch -L 3 -R "$repo"
```

Set `full_run` to the numeric ID of the run you just dispatched.

```sh
gh run watch "$full_run" --exit-status -R "$repo"
```

The **Published** summary must show `format_version: 2` and a `files` list.
An older-format drift warning is expected on migration. A drift failure can
happen **after** a publish, so check the summary and client before retrying.
An artifact-only run did not republish the stream.

If needed, set visibility to Public in GHCR package settings after approving
its contents. Build the client from `origin/main` and sync with a fresh
cache and no credentials or alternate backend. `sync` must install from the
default GHCR origin with downloaded files and the configured shards. The
local verification must exit 0.

```sh
git fetch origin
git switch --detach origin/main
probe=$(mktemp -d)
go build -o "$probe/fastvuln" ./apps/cli/cmd/fastvuln
(
  set -e
  unset FASTVULN_OCI_REPO FASTVULN_OCI_USERNAME FASTVULN_OCI_PASSWORD
  export FASTVULN_CACHE_DIR="$probe/cache"
  "$probe/fastvuln" sync --json
  "$probe/fastvuln" sync --verify
  "$probe/fastvuln" status
)
```

On failure, hold the release. If a bad publish advanced `current`, disable
both publishers, wait for active runs to finish, then restore the recorded
digest if needed for the old clients. Confirm `oras resolve` returns that
digest and check with an old client if it was format 1. Without a prior
digest, fix and rebuild. Re-enable the publishers once a good format 2
stream is ready. The live rollback has not been tested.
[ORAS digest and tag commands](https://oras.land/docs/commands/oras_tag/)

```sh
gh workflow disable build.yml -R "$repo"
gh workflow disable delta.yml -R "$repo"
oras tag "$stream@$prior" current
oras resolve "$stream:current"
```

Once the fix is ready, re-enable both workflows and dispatch the full build
again. Wait for the format 2 publish and repeat the anonymous client check.

```sh
gh workflow enable build.yml -R "$repo"
gh workflow enable delta.yml -R "$repo"
gh workflow run build.yml --ref main -R "$repo"
```

### 3. Merge the release PR

`"initial-version": "0.1.0"` in `release-please-config.json` sets the first
version; it is ignored once a release exists. A release tag points at the
release commit, which is off main, so the workflow passes release-please the
tag commit's parent (the merged release PR) as `last-release-sha`; without
it the next PR would list every commit since the first. release-please keeps a PR
titled `chore(release): 0.1.0` open with the `CHANGELOG.md` entry; dispatch
`release-please.yml` if it is missing. Check that the version is unused in
npm, then merge the PR: the workflow makes the release commit, the three tags
and the release (see [Cutting a release](#cutting-a-release)).

```sh
for p in fastvuln @nsxbet/fastvuln-{linux,darwin,win32}-{x64,arm64}; do
  npm view "$p@0.1.0" version --registry="$registry"
done
```

### 4. Enable and deploy Pages

Deploys are manual only: dispatch `pages.yml`; there is no push trigger.
Use Settings → Pages → Source → GitHub Actions. The API equivalent below
creates a site if one does not exist. Apply and verify any custom domain
settings described in [Publishing the documentation site](#publishing-the-documentation-site).
If the plan does not support Pages on a private repository, deploy after
the visibility change in step 5.
A Pages preview may itself be public. Review what it serves before enabling it.
[Pages plan requirements](https://docs.github.com/en/pages/getting-started-with-github-pages/about-github-pages)

```sh
gh api --method POST "repos/$repo/pages" -f build_type=workflow
gh api "repos/$repo/pages" --jq '{build_type, html_url}'
gh workflow run pages.yml --ref main -R "$repo"
gh run list -w pages.yml -b main -e workflow_dispatch -L 3 -R "$repo"
```

Set `pages_run` to the dispatched run ID. Check it and the deployed files
without credentials. If the install script comparison fails, check the site
base and that the deployment built the same `main` you are comparing.

```sh
gh run watch "$pages_run" --exit-status -R "$repo"
site=$(gh api "repos/$repo/pages" --jq .html_url)
curl -fsSLo /dev/null "${site%/}/"
download=$(mktemp)
curl -fsSL "${site%/}/install.sh" -o "$download"
git fetch origin
git show origin/main:install.sh > "$download.expected"
cmp "$download" "$download.expected"
```

Redeploy the same way after doc changes. To take down the site, remove any
custom DNS entry, then use Settings → Pages → Unpublish site, or
`gh api --method DELETE "repos/$repo/pages"`.

### 5. Audit, make public and publish the prepared release

Before changing visibility, scan a fresh mirror of this repository,
including PR heads. Do not scan a local clone that also fetches the old
`NSXBet/fastvuln-internal` repository. The scanner flags likely secrets in
Git patches; also review PR discussions, workflow logs, artifacts and
release drafts.

```sh
audit=$(mktemp -d)
git clone --mirror "https://github.com/$repo" "$audit/repo.git"
git -C "$audit/repo.git" fetch origin '+refs/pull/*/head:refs/audit/pr/*'
gitleaks git --redact --log-opts='--all --full-history' "$audit/repo.git"
git -C "$audit/repo.git" log --all --full-history --oneline \
  -- apps/cli/cmd/fastvuln/fastvuln
```

The rewritten history must not contain the compiled binary at
`apps/cli/cmd/fastvuln/fastvuln`: the last command must print nothing.
Rotate any real leaked credential, remediate the exposure and repeat the
audit before making the repository public.
[GitHub history cleanup limitations](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)

Before switching, confirm a read-only default `GITHUB_TOKEN`, no write
tokens or secrets for fork PRs, and no privileged checkout of fork code.
Ensure all jobs that execute fork code, including lint and benchmarks,
run on GitHub-hosted runners. Make any required workflow changes through a
reviewed PR before switching. Confirm all pinned actions work with the
public repository policy. Protect `main` with PR review and the required
CI checks, using the names `gh pr checks` shows on a recent PR. Restrict release tag creation and verify the
owner can create the three tags.

```sh
gh repo edit "$repo" --visibility public \
  --accept-visibility-change-consequences
gh repo view "$repo" --json visibility,defaultBranchRef
curl -fsSLo /dev/null "https://api.github.com/repos/$repo"
gh api "repos/$repo/actions/permissions/workflow"
gh api "repos/$repo/rules/branches/main"
```

Expect `PUBLIC`, an anonymous 200, a read-only default token and the
required checks in Settings → Rules → Rulesets or Branches. Recheck fork
settings in Actions → General and confirm the Pages URL and GHCR sync still
work anonymously. If visibility is wrong, stop release and switch back with
the same `gh repo edit` command using `--visibility private`. That does
not recall clones, logs, forks or downloads. Handle any exposure separately.
[Effects of changing visibility](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility)

Merge the release PR (step 3) and watch the run it starts:

```sh
tag=v0.1.0
version=${tag#v}
gh run list -w release-please.yml -b main -L 1 -R "$repo"
```

Set `release_run` to that run ID, then watch it.

```sh
gh run watch "$release_run" --exit-status -R "$repo"
release_sha=$(gh api "repos/$repo/commits/$tag" --jq .sha)
```

Verify the artifacts. Use
a clean environment without GitHub, npm or GHCR credentials for the install
checks.

```sh
assets=$(mktemp -d)
gh release view "$tag" -R "$repo" --json tagName,isDraft,assets
gh release download "$tag" -R "$repo" --dir "$assets"
(cd "$assets" && shasum -a 256 -c checksums.txt)

for p in fastvuln @nsxbet/fastvuln-{linux,darwin,win32}-{x64,arm64}; do
  npm view "$p@$version" version dist.attestations.url
  npm view "$p@latest" version
done
npm view "fastvuln@$version" optionalDependencies
npx --yes "fastvuln@$version" version

gobin=$(mktemp -d)
cli=github.com/NSXBet/fastvuln/apps/cli/cmd/fastvuln
GOBIN="$gobin" go install "$cli@$tag"
"$gobin/fastvuln" version
sdk="github.com/$repo/packages/fastvuln"
(cd "$gobin" && GOWORK=off go mod download -json "$sdk@$tag")

mise exec "github:$repo@$version" -- fastvuln version

bindir=$(mktemp -d)
raw=https://raw.githubusercontent.com/NSXBet/fastvuln
set -o pipefail
curl -fsSL "$raw/$tag/install.sh" | \
  FASTVULN_VERSION="$tag" FASTVULN_INSTALL_DIR="$bindir" sh
"$bindir/fastvuln" version
```

Expect a non-draft release with six CLI and two Linux builder archives, all
listed in `checksums.txt`. Every install must report `$version`.
Expect seven npm attestations and this version on all seven
`latest` tags. If the repository was public at release time, inspect each
provenance link on npmjs.com for this repository, `release.yml` and
`release_sha`. The six optional dependencies
must all name this version.

For the Action, use a disposable consumer repository with a checked-in clean
lockfile. Copy the workflow from the [CI guide](../apps/docs-web/content/ci.md),
replace its placeholder with the full `release_sha` and set the inputs
below.

```yaml
- uses: NSXBet/fastvuln@<full release_sha>
  with:
    version: v0.1.0
    cache: false
```

Check that the gate ran
before dependency installation, reported a fresh database and exited 0.
Remove the disposable workflow afterward. Do not use the SHA from `main`
or omit the version when pinning to a commit.

If publishing failed before a release exists, fix the setup and retry with
`gh run rerun "$release_run" --failed -R "$repo"`. If GitHub already has the
release, the retry starts with GoReleaser and may fail before npm. Check each
registry before any retry. Once anything is available to consumers, keep the
tags immutable and use a fixed patch release. See [A tag that is wrong](#a-tag-that-is-wrong).
If needed, deprecate each affected npm version with
`npm deprecate "$p@$version" "Use the fixed patch release"`. Point
`latest` at the fixed version if needed with
`npm dist-tag add "$p@$fixed_version" latest`. These actions do not recall copies. Remove temporary smoke files.

### 6. Smoke test as a stranger

On a clean Linux or macOS account, with no repository checkout, credentials
or existing cache, run the README's install and check commands. The small
lockfile exercise creates metadata only. It does not install lodash or run
scripts.

```sh
base=https://raw.githubusercontent.com/NSXBet/fastvuln
set -o pipefail
curl -fsSL "$base/main/install.sh" | sh
export PATH="$HOME/.local/bin:$PATH"
fastvuln sync
fastvuln check npm lodash 4.17.20
smoke=$(mktemp -d)
(
  cd "$smoke"
  npm install --package-lock-only --ignore-scripts lodash@4.17.20
  fastvuln scan --strict --sync .
)
```

Expect exit 0 from install and sync, then exit 1 for both findings. Exit 2
is no answer, not a pass. If a check fails, stop the announcement and use
the failing surface in step 5 to isolate it. Remove the temporary lockfile
directory and the installed binary from the disposable account.

## npm access after publication

The six scoped platform packages belong to the npm organization. The
unscoped `fastvuln` belongs to its first publisher. To give the organization
write access, use its actual team name in place of `developers`:

```sh
npm access grant read-write nsxbet:developers fastvuln
```

Configure npm trusted publishing for all seven packages after they exist.
Use repository `NSXBet/fastvuln` and workflow `release.yml`. The workflow
already grants `id-token: write`. Once trusted publishing is confirmed,
remove `NPM_PUBLIC_TOKEN` and revoke the bootstrap token.
[Npm trusted publishing](https://docs.npmjs.com/trusted-publishers/)

## Bumping the bundle format

A change to `BundleFormatVersion` (for example 4 to 5, [ADR-0023](adr/0023-marisa-package-index.md)) keeps the pointer at format 2. Only the bundle's `manifest.json` changes. Released clients read exactly one bundle format, so the stream and the client move together.

- **The merge is the breaking event.** `delta.yml` runs from `main` every 10 minutes, and from the merge on it cannot read the live stream. It fails at `fetch` until a full build publishes the new format. No delta publishes in that window, so `verified_at` stops moving, and clients go stale after `DefaultMaxAge` (2 h).
- **Clients of the old format** stop syncing once the stream moves. v0.1.0 and v0.1.1 print `bundle: format version 5, want 4` and exit 2 once their database is older than `DefaultMaxAge`. They fail closed. Put that string in the release notes.
- **A waiting full build can be cancelled.** Both workflows share the `fastvuln-publish` concurrency group, and a newer pending run cancels an older pending one. Pausing `delta.yml` avoids that.
- **The first publish in the new format** skips the drift and shrink checks against the live stream, which it cannot read. The cursor and shard checks still apply. Compare the package and range counts in its summary with the previous run by hand.

Order:

1. Have the feature PR approved and the release PR ready.
2. Record the rollback digest: `prior=$(oras resolve "$stream:current")`.
3. Pause the delta publisher: `gh workflow disable delta.yml -R "$repo"`.
4. Merge the feature PR.
5. Dispatch the full build from `main` and watch it, as in [step 2](#2-republish-the-database-stream).
6. Check the published bundle. Its `manifest.json` must show the new `format_version`. The pointer stays at `format_version: 2`, so the pointer alone does not tell the two formats apart.
7. Run the anonymous client check of step 2, with a client built from `main`.
8. Merge the release PR right away, then re-enable `delta.yml`.

To roll back, disable both publishers, run `oras tag "$stream@$prior" current`, and revert the feature PR on `main` before re-enabling them. Clients of the new format then stop syncing until the format moves forward again.

## Cutting a release

A release is three tags on one commit, the release commit:

| Tag | Used by |
| --- | --- |
| `packages/fastvuln/vX.Y.Z` | the Go SDK: `go get github.com/NSXBet/fastvuln/packages/fastvuln@vX.Y.Z` |
| `apps/cli/vX.Y.Z` | `go install github.com/NSXBet/fastvuln/apps/cli/cmd/fastvuln@vX.Y.Z` |
| `vX.Y.Z` | the release workflow (GoReleaser, npm) |

Go finds a module that lives in a subdirectory by the tag
`<subdirectory>/vX.Y.Z`, so each Go module needs its own tag. `go install` also
refuses a module whose `go.mod` has a `replace`, and on `main`
`apps/cli/go.mod` has one (it builds against the SDK in the repository, see
ADR-0015). The release commit is therefore a commit **made from `main` and
kept off it**. It differs from `main` only in `apps/cli/go.mod` (requires
`packages/fastvuln vX.Y.Z`, no `replace`) and `apps/cli/go.sum` (the hashes of
that SDK version, computed from the files before the tag exists).

The version comes from release-please (`release-please-config.json`,
`.release-please-manifest.json`, `.github/workflows/release-please.yml`). On
each push to `main` it updates one PR titled `chore(release): X.Y.Z` with the
next version, computed from the Conventional Commits since the last release,
and its `CHANGELOG.md` entry. Merging the PR is the release; nothing is run
by hand. The `tag` job of `release-please.yml` sees a manifest version with
no tag and:

1. Runs `bun scripts/release.ts vX.Y.Z` on a detached `main`, the edit
   `mise run release` makes locally: `apps/cli/go.mod` requires the SDK
   version without the `replace`, and `apps/cli/go.sum` gets its hashes.
2. Creates the release commit through the GitHub API, so GitHub signs it
   (Verified), and checks that its tree equals the local one.
3. Creates the tags `packages/fastvuln/vX.Y.Z`, `apps/cli/vX.Y.Z` and
   `vX.Y.Z` on it, module tags first. The commit stays off every branch.
4. Moves the merged release PR from `autorelease: pending` to
   `autorelease: tagged`, so release-please opens the next one.

Then the `publish` job starts `release.yml` on the tag with `workflow_dispatch`, so the provenance names the tag (see
[What the workflow does](#what-the-workflow-does)). If the run fails after
the tags exist, use "Re-run failed jobs": the `tag` job finds the tag and
hands it to `publish` again.

A PR opened with `GITHUB_TOKEN` does not trigger the `CI` workflow, so
required checks never report on it: push an empty commit to its branch or
re-run the checks by hand before merging.

To try the pipeline, make a prerelease by hand: on a detached `origin/main`,
`bun scripts/release.ts v1.2.3-rc.1` and run the commands it prints. Pushing
the `v` tag starts `release.yml`. The GitHub release is marked as a
prerelease and npm gets the dist-tag `next` instead of `latest`.

Check the result once the public release is up:

```sh
gobin=$(mktemp -d)
cli=github.com/NSXBet/fastvuln/apps/cli/cmd/fastvuln
GOBIN="$gobin" go install "$cli@v1.2.3"
"$gobin/fastvuln" version   # fastvuln 1.2.3
```

### Why the release is not committed on main

With the `replace` gone, `main` would require an SDK version that must exist
before CI can pass on the very commit that names it, and `go mod tidy` (which
ignores `go.work`) would resolve the CLI against the last released SDK, so it
fails as soon as the CLI uses something the SDK gained since. Keeping the
`replace` on `main` keeps `mise run fmt`, `go.work`, CI and local work as they are.

The cost: a release commit is not an ancestor of `main` nor of the next release
commit, so GoReleaser cannot find the previous tag by itself. The workflow sets
`GORELEASER_CURRENT_TAG` and `GORELEASER_PREVIOUS_TAG`. The release commit
message starts with `chore(release):`, which the changelog filter drops.

### A tag that is wrong

The Go proxy and the checksum database remember a version for good, so a tag
that anyone has fetched cannot be moved or reused. Delete and recreate local
tags before pushing if needed. Once a release is available to consumers,
leave all three tags in place and publish the next patch version.

### `go install`, the SDK and a private repository

`go install` and `go get` of the CLI or the SDK work only when Go can read the
repository. While `NSXBet/fastvuln` is private, users need
`GOPRIVATE=github.com/NSXBet/fastvuln` and git credentials for it. Once it is
public nothing is needed: the Go proxy fetches a tag on the first request,
which can take a minute. A `go install` build has no ldflags, so
`fastvuln version` reads the module version from the binary and prints the same
as the release archives.

## What the workflow does

`.github/workflows/release.yml`, one run at a time (`concurrency`):

1. Checks out the tag and installs Go, Bun and syft with mise. While the
   repository is private it lets Go read the SDK tag from GitHub.
2. Runs `govulncheck` on both modules and stops on any known vulnerability
   the code reaches, in a dependency or in the Go toolchain.
3. Runs GoReleaser (pinned in the workflow): builds `fastvuln` for
   linux/darwin/windows on amd64/arm64 and `fastvuln-build` for linux,
   archives them, writes an SPDX and a CycloneDX SBOM per archive and
   `checksums.txt`, and publishes the GitHub release with all of them.
4. Builds the seven npm packages from `dist/` with
   `packages/cli-npm/scripts/build.ts` and packs them into tarballs.
5. Attests SLSA build provenance (Sigstore, `actions/attest-build-provenance`)
   for the archives, `checksums.txt`, the SBOMs and the npm tarballs, and
   uploads the bundle as `fastvuln_X.Y.Z_provenance.sigstore.json`.
6. Publishes the attested tarballs with `npm publish --access public`, plus
   `--provenance` when the repository is public, the six platform packages
   first and `fastvuln` last. A package version that is already on the
   registry is skipped. A job retry starts with GoReleaser, which can fail if
   the GitHub release already exists.

Verify any release file, online or with the bundle:

```sh
gh attestation verify fastvuln_X.Y.Z_linux_amd64.tar.gz --repo NSXBet/fastvuln
gh attestation verify fastvuln_X.Y.Z_linux_amd64.tar.gz --repo NSXBet/fastvuln \
  --bundle fastvuln_X.Y.Z_provenance.sigstore.json
```

### Why the release is not a draft

`release.draft` is `false`. `install.sh` downloads the archives from the
release URL, and the npm packages are built from the same files; a draft
release serves its assets only to people with write access, so every
install would get a 404 until someone clicked "Publish". If you want a review gate, do it before tagging, not after.

## Dry run locally

```sh
goreleaser=github.com/goreleaser/goreleaser/v2@v2.20.5
go run "$goreleaser" check
go run "$goreleaser" release --snapshot --clean --skip=publish
bun packages/cli-npm/scripts/build.ts \
  --version 0.0.1 --dist dist --out dist/npm
```

Everything lands in `dist/` (git-ignored): archives, `checksums.txt` and the
npm directories. Keep the
version in the commands equal to `GORELEASER_VERSION` in the workflow.

## Publishing the documentation site

The site in `apps/docs-web` is published by `pages.yml`, by manual dispatch
only (`gh workflow run pages.yml --ref main`); there is no push trigger.
Pages must use Source = GitHub Actions (step 4).

The site lives at one of two addresses, and each needs one setting, a
repository variable (Settings, Secrets and variables, Actions, Variables):

| Address | Variable | Notes |
| --- | --- | --- |
| `https://nsxbet.github.io/fastvuln/` | none (`DOCS_BASE` defaults to `/fastvuln/`) | the project address |
| a custom domain, for example `https://docs.example.com/` | `DOCS_BASE` = `/` and `DOCS_DOMAIN` = the domain | the site lives at the root |

For a custom domain, also:

1. Verify the domain in organization Settings → Pages → Add a domain.
2. Enter the hostname in repository Settings → Pages → Custom domain.
3. Create the DNS `CNAME` pointing the subdomain to `nsxbet.github.io`.
   Turn on Enforce HTTPS after the certificate is issued.

`DOCS_DOMAIN` writes a `CNAME` file into the deployment artifact. GitHub
ignores that file for an Actions deployment. Set the domain in Pages
settings even when the variable is set.
[GitHub Pages custom domains](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site)

The site serves `install.sh`, copied from the root of the repository at
build time, so `curl -fsSL https://<site>/install.sh | sh` works. The docs
still show the `raw.githubusercontent.com` URL.

A Pages site is public, even when the repository is private (unless the
organisation is on GitHub Enterprise Cloud and limits the visibility of
the site). Publish only what may be read by anyone.

Try a base locally: `mise run docs-preview` builds under `/fastvuln/` and
serves it at `http://localhost:4321/fastvuln/`; `DOCS_BASE=/ mise run
docs-preview` serves it at the root.

## Distribution limitations

- The macOS binaries are **not signed or notarized**. `install.sh`, mise, npm and
  `go install` do not set the quarantine attribute, so Gatekeeper does not
  stop them. Archives downloaded by hand in a browser need
  `xattr -dr com.apple.quarantine fastvuln`; proper signing and
  notarization replaces this.
- No SLSA provenance or signatures for the archives. Only the npm packages
  carry provenance (`--provenance`), and only when released from a public
  repository. `checksums.txt` is not signed.
- No Windows package manager (Scoop, winget) and no Linux packages.
