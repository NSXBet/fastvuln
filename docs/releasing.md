# Releasing

## First publication

Budget about an hour of owner time once the accounts, approvals and history
review are in place. Job queues, the full build (45-minute timeout), and DNS
can extend elapsed time. Stop at a failed check unless an expected result
is listed. Use Bash in a clean checkout
with the pinned tools, `gh`, Gitleaks, ORAS and owner credentials.

**Release order.** Prepare and tag the release locally in step 4. Push the
tags in step 6, after the repository is public. The release job always uses
`npm publish --provenance`, and npm requires a public source repository.
Preflight Pages in step 5 if the plan supports it for private repositories.
The release workflow, live sync, package installs and Pages deployment
below are owner checks. They have not been run against a release.
[Npm provenance requirements](https://docs.npmjs.com/generating-provenance-statements/)

### 1. Settle the prerequisites

- **npm names.** Confirm publishing rights in the npm org for `@nsxbet` and the first publisher for `fastvuln`. The names are in `packages/cli-npm/scripts/build.ts` and the scope is also in `packages/cli-npm/bin/fastvuln.cjs`.
- **Homebrew.** Confirm the public `NSXBet/homebrew-tap` has a default branch (it had `main` on 2026-12-09). Confirm a fine-grained token with Contents read/write on that tap only, stored in Settings → Secrets and variables → Actions → Secrets as `HOMEBREW_TAP_TOKEN`.
- **npm token.** In the same Secrets panel, set `NPM_PUBLIC_TOKEN` to a granular token with direct publish and bypass-2FA access to all seven packages. Select the package and scope permissions in npm, not just organization administration.
- **Docs address.** In Actions → Variables, leave `DOCS_BASE` and `DOCS_DOMAIN` unset for `https://nsxbet.github.io/fastvuln/`, or set `DOCS_BASE=/` and `DOCS_DOMAIN` to the verified hostname. See [Publishing the documentation site](#publishing-the-documentation-site).
- **Compression.** In Actions → Variables, leave `FASTVULN_ZSTD` unset for the built-in encoder. Set it to `zstd -19` only after `zstd --version` succeeds on the publisher's runner.
- **GHCR.** In Actions → Variables, set `FASTVULN_OCI_REPO` to `ghcr.io/nsxbet/fastvuln-bundle` and leave `FASTVULN_S3_BUCKET` unset. In the package's settings, grant this repository Actions write access and confirm public visibility is approved. Make it public in step 3 if needed.
- **Copyright.** Confirm the holder in `LICENSE` (`Copyright (c) 2026 NSXBet`). Correct it in the reviewed merge if needed.

```sh
repo=NSXBet/fastvuln
registry=https://registry.npmjs.org
npm view fastvuln version --registry="$registry"
npm view @nsxbet/playwright-orchestrator version --registry="$registry"
for p in @nsxbet/fastvuln-{linux,darwin,win32}-{x64,arm64}; do
  npm view "$p" version --registry="$registry"
done
gh repo view NSXBet/homebrew-tap --json visibility,defaultBranchRef
gh secret list -R "$repo"
```

On 2026-12-09 the seven target names all returned E404 on the public
registry. The scoped lookup of an existing public package returned a version,
so `@nsxbet` already exists. This is a point-in-time check, not a reservation
or proof of publish access. Resolve a collision before continuing. Secret
names prove presence, not validity. Check [npm token rules](https://docs.npmjs.com/about-access-tokens/) before tagging. npm lists January 2027 for ending direct granular-token publishes. If it no longer accepts the bootstrap token, stop and update the release workflow for npm staging. GHCR visibility and Pages eligibility could not be confirmed with the available read access. If setup is wrong,
restore the saved variable values, revoke or replace the affected token and
remove its secret if it is no longer used. Do not make a GHCR package public
until its retained versions are cleared for publication. GitHub cannot make it
private again. [GHCR package visibility](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)

### 2. Reorganize and merge PR #8

PR #8 targets `main`. On 2026-12-09 the local `feat/monorepo` was 16
commits ahead of the pushed head. Include the reviewed later work and this
runbook in the local branch first. Reorganize on a separate branch before
pushing. The squash below preserves the final tree changes without carrying
the add-then-delete of the compiled binary into the new commits. Do not
force-push `main`.

```sh
git fetch origin
git rev-list --left-right --count origin/feat/monorepo...feat/monorepo
gh pr view 8 -R "$repo" --json state,baseRefName,headRefName,headRefOid
old_pr=$(git rev-parse origin/feat/monorepo)
git switch -c publication/review origin/main
git merge --squash feat/monorepo
git diff --cached --stat
git diff --cached --check
test -z "$(git ls-files apps/cli/cmd/fastvuln/fastvuln)"
git commit -m "feat: prepare fastvuln for public release"
mise run ci
```

If `git merge --squash` conflicts, resolve it on the review branch before
committing. If the counts or PR head changed, reconcile incoming work
before pushing.
Review the staged tree against the local feature branch and the current
`main`. If the squash needs changes, fix them on `publication/review`;
the original branch is untouched. Check the new head does not track
`apps/cli/cmd/fastvuln/fastvuln`. The owner can then update PR #8 in place:

```sh
new_pr=$(git rev-parse HEAD)
remote_ref=refs/heads/feat/monorepo
git push --force-with-lease="$remote_ref:$old_pr" origin "HEAD:$remote_ref"
gh pr view 8 -R "$repo" --json headRefOid,reviewDecision
gh pr checks 8 -R "$repo" --watch
gh pr merge 8 -R "$repo" --squash --match-head-commit "$new_pr"
gh pr view 8 -R "$repo" --json state,mergeCommit
git fetch origin
```

Use the reviewed whole-branch PR description. Confirm the new SHA, approvals
and green checks before merging, then confirm `MERGED` and the commit on
`origin/main`. Before merge, undo a bad PR update with the command below
only if nobody has advanced the head. If merged, revert the squash through a
reviewed PR. Do not reset `main`.

```sh
git push --force-with-lease="$remote_ref:$new_pr" origin \
  "$old_pr:$remote_ref"
```

### 3. Republish the database stream

After the merge, run `build-full` from `main` **before releasing an updated
client**. [ADR-0016](adr/0016-incremental-compressed-sync.md) changes the
pointer from format 1 to 2. Old clients cannot read format 2, new clients
cannot read format 1, and a delta cannot do the migration. Tell anyone using
pre-release builds to keep their cached database until they can update.
Record the old OCI manifest digest if `current` already exists, using ORAS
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
its contents. Build the client from the merged checkout and sync with a fresh
cache and no credentials or alternate backend. `sync` must install from the
default GHCR origin with downloaded files and the configured shards. The
local verification must exit 0.

```sh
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

### 4. Prepare the first release tags

Use `v1.0.0` for the first stable release unless the owner chooses a
different version. Check that all three tags are absent on GitHub and that
this version is unused in npm. From a clean, detached `origin/main`:

```sh
tag=v1.0.0
version=${tag#v}
sdk_tag=packages/fastvuln/$tag
cli_tag=apps/cli/$tag
git ls-remote --tags origin "$tag" "$sdk_tag" "$cli_tag"
for p in fastvuln @nsxbet/fastvuln-{linux,darwin,win32}-{x64,arm64}; do
  npm view "$p@$version" version --registry="$registry"
done
```

Continue only if the tag lookup returned no refs and all seven npm lookups
returned E404.

```sh
git switch --detach origin/main
bun scripts/release.ts "$tag"
git diff --check
git diff
git commit -am "chore(release): $tag"
git tag "$sdk_tag"
git tag "$cli_tag"
git tag "$tag"
release_sha=$(git rev-parse "$tag^{commit}")
git show --stat "$release_sha"
```

Only `apps/cli/go.mod` and `apps/cli/go.sum` should change. Verify and keep
this commit off branches.

```sh
test "$(git rev-parse "$sdk_tag^{commit}")" = "$release_sha"
test "$(git rev-parse "$cli_tag^{commit}")" = "$release_sha"
```

Before pushing anything, undo with `git tag -d "$sdk_tag" "$cli_tag" "$tag"`
and `git switch publication/review`. If preparation failed before the commit,
run `git restore -- apps/cli/go.mod apps/cli/go.sum`. After any later PR,
compare `git diff "$release_sha^" origin/main` after fetching. If changes
other than the Pages trigger landed, rebuild the unpublished tags from the
newly reviewed base.

The two module tags enable the public SDK and `go install`. The root tag
starts `release.yml`, which publishes the GitHub release, a Homebrew cask and
seven npm packages. Run the artifact checks in step 6 after pushing the tags.

### 5. Enable, test and automate Pages

Use Settings → Pages → Source → GitHub Actions. The API equivalent below
creates a site if one does not exist. Apply and verify any custom domain
settings described in [Publishing the documentation site](#publishing-the-documentation-site).
If the plan does not support Pages on a private repository, perform the
deployment and trigger change after the visibility check in step 6.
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

Once the manual deploy passes, add this under `on:` in
`.github/workflows/pages.yml`, retaining `workflow_dispatch`:

```yaml
  push:
    branches: [main]
```

Create the Pages branch before editing. Commit the trigger only, then open
a PR for review.

```sh
git switch -c publication/pages origin/main
# Edit .github/workflows/pages.yml as shown above.
git add .github/workflows/pages.yml
git commit -m "ci(pages): deploy on pushes to main"
git push -u origin publication/pages
gh pr create -R "$repo" --base main --head publication/pages --fill
```

Merge the edit through the reviewed PR. Check that the resulting push to
`main` appears in `gh run list -w pages.yml -b main -e push -L 3 -R "$repo"`
and that the site still passes the checks above. Undo a faulty trigger by
reverting that PR. To take down the site, remove any custom DNS entry,
then use Settings → Pages → Unpublish site, or
`gh api --method DELETE "repos/$repo/pages"` to remove the Pages site.

### 6. Audit, make public and publish the prepared release

Before changing visibility, scan both the local history and a fresh remote
mirror, including PR heads. The scanner flags likely secrets in Git patches;
also review old PR discussions, workflow logs, artifacts and release drafts.

```sh
audit=$(mktemp -d)
git clone --mirror "https://github.com/$repo" "$audit/repo.git"
git -C "$audit/repo.git" fetch origin '+refs/pull/*/head:refs/audit/pr/*'
gitleaks git --redact --log-opts='--all --full-history' "$audit/repo.git"
gitleaks git --redact --log-opts='--all --full-history' .
git log --all --full-history -- apps/cli/cmd/fastvuln/fastvuln
```

The old PR history contains a 20,259,908-byte binary at
`apps/cli/cmd/fastvuln/fastvuln`. `00cfa05` removes it from the tree, not
from old refs or PR views. Review the binary separately (a patch scan is not
a binary audit) and decide explicitly whether the old object may be public.
If it must not be exposed, stop. Rewriting the branch alone does not remove
GitHub's cached PR refs. Rotate any real leaked credential, remediate the
exposure and repeat the audit before making the repository public.
[GitHub history cleanup limitations](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)

Before switching, confirm a read-only default `GITHUB_TOKEN`, no write
tokens or secrets for fork PRs, and no privileged checkout of fork code.
Ensure all jobs that execute fork code, including lint and benchmarks,
run on GitHub-hosted runners. Make any required workflow changes through a
reviewed PR before switching. Confirm all pinned actions work with the
public repository policy. Protect `main` with PR review
and the required CI checks for the reviewed head. Use the names displayed by
`gh pr checks 8 -R "$repo"`. Restrict release tag creation and verify the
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

Push the Go module tags first. Push the root tag only if both are on GitHub.

```sh
git push origin "refs/tags/$sdk_tag" "refs/tags/$cli_tag"
git ls-remote --tags origin "$sdk_tag" "$cli_tag"
git push origin "refs/tags/$tag"
gh run list -w release.yml --commit "$release_sha" -e push -L 3 -R "$repo"
```

Set `release_run` to the run ID for this tag, then watch it.

```sh
gh run watch "$release_run" --exit-status -R "$repo"
```

Verify the artifacts. Use
a clean environment without GitHub, npm or GHCR credentials for the install
checks. Run the Homebrew check on macOS.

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

brew install nsxbet/tap/fastvuln
fastvuln version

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
Confirm the cask in `Casks/fastvuln.rb` names this version and its archive
checksums. Expect seven npm attestations and this version on all seven
`latest` tags. On npmjs.com, inspect each provenance link for this
repository, `release.yml` and `release_sha`. The six optional dependencies
must all name this version.

For the Action, use a disposable consumer repository with a checked-in clean
lockfile. Copy the workflow from the [CI guide](../apps/docs-web/content/ci.md),
replace its placeholder with the full `release_sha` and set the inputs
below. Use the chosen tag if it differs from the example.

```yaml
- uses: NSXBet/fastvuln@<full release_sha>
  with:
    version: v1.0.0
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
`npm dist-tag add "$p@$fixed_version" latest`. Revert a bad cask through the
tap's review process. These actions do not recall copies. Remove temporary smoke files and run
`brew uninstall --cask nsxbet/tap/fastvuln` on the disposable Mac.

### 7. Smoke test as a stranger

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
the failing surface in step 6 to isolate it. Remove the temporary lockfile
directory and the installed binary from the disposable account.

A public release uses a `v*` tag and two Go module tags. Pushing the root
tag builds the binaries, creates the GitHub release, updates the Homebrew tap
for stable releases and publishes the npm packages.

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

## Cutting a release

A release is three tags on one commit, the release commit:

| Tag | Used by |
| --- | --- |
| `packages/fastvuln/vX.Y.Z` | the Go SDK: `go get github.com/NSXBet/fastvuln/packages/fastvuln@vX.Y.Z` |
| `apps/cli/vX.Y.Z` | `go install github.com/NSXBet/fastvuln/apps/cli/cmd/fastvuln@vX.Y.Z` |
| `vX.Y.Z` | the release workflow (GoReleaser, Homebrew, npm) |

Go finds a module that lives in a subdirectory by the tag
`<subdirectory>/vX.Y.Z`, so each Go module needs its own tag. `go install` also
refuses a module whose `go.mod` has a `replace`, and on `main`
`apps/cli/go.mod` has one (it builds against the SDK in the repository, see
ADR-0015). The release commit is therefore a commit **made from `main` and
kept off it**. It differs from `main` only in `apps/cli/go.mod` (requires
`packages/fastvuln vX.Y.Z`, no `replace`) and `apps/cli/go.sum` (the hashes of
that SDK version, computed from the files before the tag exists).

```sh
git fetch origin
git switch --detach origin/main      # the script refuses to run on a branch
bun scripts/release.ts v1.2.3        # edits go.mod and go.sum
git diff                             # two files, a few lines
git commit -am "chore(release): v1.2.3"
git tag packages/fastvuln/v1.2.3
git tag apps/cli/v1.2.3
git tag v1.2.3
git push origin refs/tags/packages/fastvuln/v1.2.3 refs/tags/apps/cli/v1.2.3
git push origin refs/tags/v1.2.3     # last: starts release workflow
git switch main
```

The script prints the commands from `git commit` on; it does not run them. Do
not push the commit to a branch and do not merge it. The order matters: the
workflow builds a commit that requires `packages/fastvuln v1.2.3`, so that tag
has to be on GitHub before the `v` tag starts the run.

Use a prerelease version such as `v1.2.3-rc.1` to try the pipeline: the GitHub
release is marked as a prerelease, the cask is not pushed to the tap, and npm
gets the dist-tag `next` instead of `latest`.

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

1. Checks out the full history and installs Go and Bun with mise. While the
   repository is private it lets Go read the SDK tag from GitHub; it always
   names the current and previous tag for GoReleaser.
2. Runs GoReleaser (pinned in the workflow): builds `fastvuln` for
   linux/darwin/windows on amd64/arm64 and `fastvuln-build` for linux,
   archives them, writes `checksums.txt`, publishes the GitHub release, and
   pushes the cask to the tap.
3. Builds the seven npm package directories from `dist/` with
   `packages/cli-npm/scripts/build.ts`, the version being the tag without `v`.
4. Publishes them with `npm publish --access public --provenance`, the six
   platform packages first and `fastvuln` last. A package version that is
   already on the registry is skipped. A job retry starts with GoReleaser,
   which can fail if the GitHub release already exists. Do not publish
   locally without provenance. Use the recovery guidance in step 6.

### Why the release is not a draft

`release.draft` is `false`. The cask downloads the archives from the release
URL, and the npm packages are built from the same files; a draft release
serves its assets only to people with write access, so every `brew install`
would get a 404 in the window between the tap update and someone clicking
"Publish". If you want a review gate, do it before tagging, not after.

## Dry run locally

```sh
goreleaser=github.com/goreleaser/goreleaser/v2@v2.20.5
go run "$goreleaser" check
go run "$goreleaser" release --snapshot --clean --skip=publish
bun packages/cli-npm/scripts/build.ts \
  --version 0.0.1 --dist dist --out dist/npm
```

Everything lands in `dist/` (git-ignored): archives, `checksums.txt`, the
generated cask under `dist/homebrew/Casks/`, and the npm directories. Keep the
version in the commands equal to `GORELEASER_VERSION` in the workflow.

## Publishing the documentation site

The site in `apps/docs-web` is published by `pages.yml`. Step 5 enables
GitHub Actions as the Pages source, verifies a manual deployment and adds
the push trigger for `main`. Keep manual dispatch for recovery.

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

- The macOS binaries are **not signed or notarized**. The cask removes the
  quarantine attribute after install (`xattr`) so Gatekeeper does not block
  the binary. This bypasses a macOS protection and Apple may stop honouring
  it; proper signing and notarization replaces it. Archives downloaded by hand
  still need `xattr -dr com.apple.quarantine fastvuln`.
- No SLSA provenance or signatures for the archives. Only the npm packages
  carry provenance (`--provenance`). `checksums.txt` is not signed.
- No Windows package manager (Scoop, winget) and no Linux packages.
