# Releasing

A release is a `v*` tag (plus two Go module tags, see below). Pushing it builds the binaries, creates the GitHub
release, updates the Homebrew tap and publishes the npm packages.

## One-time setup (the owner, by hand)

1. **Homebrew tap.** Create the repository `NSXBet/homebrew-tap` (public, with
   at least one commit so the default branch exists). GoReleaser writes
   `Casks/fastvuln.rb` there.
2. **Tap token.** Create a fine-grained personal access token limited to
   `NSXBet/homebrew-tap` with `Contents: Read and write`. Store it as the
   repository secret `HOMEBREW_TAP_TOKEN` in `NSXBet/fastvuln`.
3. **npm.** The `nsxbet` organisation on npm must own the scope `@nsxbet`.
   The packages are `fastvuln` and six `@nsxbet/fastvuln-<os>-<cpu>`
   (`linux-x64`, `linux-arm64`, `darwin-x64`, `darwin-arm64`, `win32-x64`,
   `win32-arm64`). Either:
   - create an automation or granular access token with publish rights and
     store it as the secret `NPM_TOKEN`; or
   - after the first publish, configure npm trusted publishing for each of the
     seven packages (repository `NSXBet/fastvuln`, workflow `release.yml`).
     Trusted publishing needs the package to exist, so the first release
     still needs the token. The workflow already has `id-token: write`.
4. **Team access for the unscoped package.** Packages under `@nsxbet/` belong
   to the organisation. `fastvuln` is unscoped, so it belongs to whoever
   publishes it first. Give the organisation team access afterwards:

   ```sh
   npm access grant read-write nsxbet:developers fastvuln
   ```

   The form is `npm access grant <read-only|read-write> <scope:team> [<package>]`
   (checked against `npm access --help`, npm 11). Use the real team name in
   place of `developers`.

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
bun scripts/release.ts v1.2.3        # edits apps/cli/go.mod and go.sum, prints the rest
git diff                             # two files, a few lines
git commit -am "chore(release): v1.2.3"
git tag packages/fastvuln/v1.2.3
git tag apps/cli/v1.2.3
git tag v1.2.3
git push origin refs/tags/packages/fastvuln/v1.2.3 refs/tags/apps/cli/v1.2.3
git push origin refs/tags/v1.2.3     # last: this one starts the release workflow
git switch main
```

The script prints the commands from `git commit` on; it does not run them. Do
not push the commit to a branch and do not merge it. The order matters: the
workflow builds a commit that requires `packages/fastvuln v1.2.3`, so that tag
has to be on GitHub before the `v` tag starts the run.

Use a prerelease version such as `v1.2.3-rc.1` to try the pipeline: the GitHub
release is marked as a prerelease, the cask is not pushed to the tap, and npm
gets the dist-tag `next` instead of `latest`.

Check the result once the tags are up (the repository has to be public, or
`GOPRIVATE=github.com/NSXBet/fastvuln` set with git access to it):

```sh
GOBIN=$(mktemp -d) go install github.com/NSXBet/fastvuln/apps/cli/cmd/fastvuln@v1.2.3
"$GOBIN/fastvuln" version   # fastvuln 1.2.3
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
that anyone has fetched cannot be moved or reused. If a release is bad, publish
the next patch version. Before anyone has fetched it, a tag may be deleted from
GitHub and cut again.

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
   already on the registry is skipped, so a failed run can be re-run with
   "Re-run failed jobs". GoReleaser, however, refuses to create a release that
   already exists: if it succeeded and only npm failed, publish the rest from
   your machine, or delete the release and re-run.

### Why the release is not a draft

`release.draft` is `false`. The cask downloads the archives from the release
URL, and the npm packages are built from the same files; a draft release
serves its assets only to people with write access, so every `brew install`
would get a 404 in the window between the tap update and someone clicking
"Publish". If you want a review gate, do it before tagging, not after.

## Dry run locally

```sh
go run github.com/goreleaser/goreleaser/v2@v2.20.5 check
go run github.com/goreleaser/goreleaser/v2@v2.20.5 release --snapshot --clean --skip=publish
bun packages/cli-npm/scripts/build.ts --version 0.0.1 --dist dist --out dist/npm
```

Everything lands in `dist/` (git-ignored): archives, `checksums.txt`, the
generated cask under `dist/homebrew/Casks/`, and the npm directories. Keep the
version in the commands equal to `GORELEASER_VERSION` in the workflow.

## Publishing the documentation site

The site in `apps/docs-web` is published with GitHub Pages by the workflow
`pages.yml`, which only runs by hand (Actions, pages, Run workflow) until
the owner adds a `push` trigger. Pages must first be enabled once:
Settings, Pages, Source "GitHub Actions". Nothing else is needed for the
workflow to deploy.

The site lives at one of two addresses, and each needs one setting, a
repository variable (Settings, Secrets and variables, Actions, Variables):

| Address | Variable | Notes |
| --- | --- | --- |
| `https://nsxbet.github.io/fastvuln/` | none (`DOCS_BASE` defaults to `/fastvuln/`) | the project address |
| a custom domain, for example `https://docs.example.com/` | `DOCS_BASE` = `/` and `DOCS_DOMAIN` = the domain | the site lives at the root |

For a custom domain, also:

1. Create a DNS `CNAME` record from the domain to `nsxbet.github.io`.
2. Enter the domain in Settings, Pages, Custom domain, and turn on
   "Enforce HTTPS" once the certificate is issued.
3. Verify the domain at the organisation level (organisation Settings,
   Pages, Add a domain), so nobody else can claim it.

The site serves `install.sh`, copied from the root of the repository at
build time, so `curl -fsSL https://<site>/install.sh | sh` works. The docs
still show the `raw.githubusercontent.com` URL.

A Pages site is public, even when the repository is private (unless the
organisation is on GitHub Enterprise Cloud and limits the visibility of
the site). Publish only what may be read by anyone.

Try a base locally: `mise run docs-preview` builds under `/fastvuln/` and
serves it at `http://localhost:4321/fastvuln/`; `DOCS_BASE=/ mise run
docs-preview` serves it at the root.

## Not done yet

- The macOS binaries are **not signed or notarized**. The cask removes the
  quarantine attribute after install (`xattr`) so Gatekeeper does not block
  the binary. This bypasses a macOS protection and Apple may stop honouring
  it; proper signing and notarization replaces it. Archives downloaded by hand
  still need `xattr -dr com.apple.quarantine fastvuln`.
- No SLSA provenance or signatures for the archives. Only the npm packages
  carry provenance (`--provenance`). `checksums.txt` is not signed.
- No Windows package manager (Scoop, winget) and no Linux packages.
