# Releasing

A release is a `v*` tag. Pushing it builds the binaries, creates the GitHub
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

Tag the commit on `main` and push the tag:

```sh
git switch main
git pull
git tag v1.2.3
git push origin v1.2.3
```

Use a prerelease tag such as `v1.2.3-rc.1` to try the pipeline: the GitHub
release is marked as a prerelease, the cask is not pushed to the tap, and npm
gets the dist-tag `next` instead of `latest`.

## What the workflow does

`.github/workflows/release.yml`, one run at a time (`concurrency`):

1. Checks out the full history and installs Go and Bun with mise.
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

## Not done yet

- The macOS binaries are **not signed or notarized**. The cask removes the
  quarantine attribute after install (`xattr`) so Gatekeeper does not block
  the binary. This bypasses a macOS protection and Apple may stop honouring
  it; proper signing and notarization replaces it. Archives downloaded by hand
  still need `xattr -dr com.apple.quarantine fastvuln`.
- No SLSA provenance or signatures for the archives. Only the npm packages
  carry provenance (`--provenance`). `checksums.txt` is not signed.
- No Windows package manager (Scoop, winget) and no Linux packages.
