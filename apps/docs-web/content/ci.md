---
title: CI gate
description: Scan the selected lockfiles before the dependency install step.
group: How-to guides
order: 2
icon: brand:github-actions
---

# CI gate

Put the gate before the install. `fastvuln scan` reads the selected
[lockfiles](security.md#10-know-what-is-not-checked) without installing
dependencies. If the workflow honors a failure, the later install step
does not start. Scripts, build backends or `setup.py` from that skipped
step cannot run. The gate says nothing about steps that already ran.
See the [protection contract](protection-contract.md).

That order is the point of the gate. A scan after `bun install`, `npm ci`, `pnpm install`, `uv sync` or `pip install` may still fail the job, but a malicious package could already have run with the runner's network and any secrets the job holds.

```sh
fastvuln sync --revalidate --trigger ci &&
  fastvuln scan --strict --no-project-policy .
```

| Flag | Why |
|---|---|
| `--strict` | an unknown verdict or a skipped entry (a range in `requirements.txt`, an ecosystem fastvuln does not support) exits `2` instead of `0` |
| `--revalidate` | check the pointer, manifest and any reused files against the origin before scanning |
| `--json` | keep the report as a build artifact; it follows the [JSON schema](reference.md#json-report) and says whether the scan synced |
| `--no-project-policy` | ignore project exceptions from the checkout while keeping any machine policy |

The default `--max-age` of 2 hours already suits a gate: the publisher confirms the database every 10 minutes while it is healthy. Do not raise it to make a stale database pass.

### Keep policy separate from the change under test

A pull request can change the lockfile and `.fastvuln.toml` together. Do not load [exceptions](install-hooks.md#exceptions) from that checkout. Use `--no-project-policy` on a runner with no machine policy. To exclude machine policy too, pass an empty file with `--policy`. To apply reviewed exceptions, pass a copy of the file from the protected base revision. For example, after fetching the protected `origin/main`:

```sh
policy=$(mktemp "$RUNNER_TEMP/fastvuln-policy.XXXXXX")
git show origin/main:.fastvuln.toml > "$policy" || exit 2
fastvuln scan --strict --policy "$policy" .
```

An exception merged first can apply to a dependency added later. Review exception changes as you would code and scope each one to the package and version when possible.

## GitHub Actions

The `NSXBet/fastvuln` action installs the release, restores and verifies the database, runs the gate and writes a summary on the job. Use it as the step right after checkout, and put the install after it:

```yaml
name: fastvuln
on:
  pull_request:
  schedule:
    - cron: "17 5 * * *"
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-24.04
    steps:
      # actions/checkout v4.4.0
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      # The gate: reads the lockfiles, installs nothing.
      # Pin the commit of the release tag, and name the release.
      - uses: NSXBet/fastvuln@<commit of the v1.2.3 tag>
        with:
          version: v1.2.3
          lockfiles: bun.lock
      # Only a clean gate gets here.
      - run: |
          test ! -e bun.lockb
          test ! -L bun.lockb
          bun install --frozen-lockfile
```

While the fastvuln repository is private, other repositories cannot use the action, and the release downloads and the raw `install.sh` link return 404 without a token. Until it is public, point `release-origin` at a mirror of the release files; provenance verification still applies.

List the exact lockfiles your frozen install consumes, relative to the checkout. Keep the shadow-file guards, including symlinks. The Bun example scans only `bun.lock` and rejects the legacy binary path. A package-lock-only gate must reject `npm-shrinkwrap.json` because npm can use it instead and the scan can report zero packages. For multiple installs, separate paths with commas, for example `web/bun.lock,api/uv.lock`. A lockfile found as a symlink is reported as unreadable, not silently skipped.

Let the job stop if the gate fails. A passing gate still only covers
the selected inputs. A requirements file that pins direct dependencies
can leave transitive versions unscanned. Pin the full closure and make
the install use it.

The action applies no exceptions by default. With `exceptions: base`, it uses the base commit for pull requests targeting the default branch and the revision before the push for pushes to that branch. The action takes both revisions from the runner event and does not accept a caller-supplied SHA. Other events, other refs, and pushes without a previous revision apply no exceptions, and the summary says so. The gate and shims use the same selection. They never read exceptions from the checkout being checked or from machine policy.

Enable `exceptions: base` only if you trust the default branch's protection and its review process for policy changes. If the commit is missing in a shallow checkout, the action fetches it from the checkout's origin. An unavailable commit, missing or nonregular `.fastvuln.toml`, or a file over 64 KiB fails with exit `2`. The gate lists each applied exception in the job summary.

Pin the action by commit, as you do the others: a tag can be moved, a commit cannot. Set `version` explicitly, even when using a tag in `uses`: a branch can have the same name. The action never installs "the latest release". Before extracting or running the archive, the action verifies its GitHub build attestation against the fastvuln release workflow, the release tag and the commit that tag points to. It does not trust a checksum from the release download. It uses the job's GitHub token with `gh` (preinstalled on GitHub-hosted runners) and puts the verified binary on `PATH`.

### The shims

```yaml
      # setup-node first: it puts its own npm first on PATH.
      # actions/setup-node v4.4.0
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020
        with:
          node-version: 24.22.3
      - uses: NSXBet/fastvuln@<commit of the v1.2.3 tag>
        with:
          version: v1.2.3
          lockfiles: package-lock.json
          shims: true
      - run: |
          test ! -e npm-shrinkwrap.json
          test ! -L npm-shrinkwrap.json
          npm ci
```

With `shims: true` the action also puts the [shims](install-hooks.md#shims-instead-of-aliases) first on `PATH`. They check an [allowlist of npm, pip, pip3 and uv commands](install-hooks.md#what-a-wrapper-checks-and-what-it-lets-through). For those checks, an unsuppressed malware finding or vulnerability at or above `fatal-severity` (default `high`) refuses the install. The shims do not cover Bun or pnpm, which have their own [hooks](install-hooks.md); the gate before the install covers those.

Commands like `python -m pip` and tools invoked by absolute paths bypass the shims. Runtime setup after the action, such as `setup-node` or `setup-python`, can put the real tools ahead of the shims on `PATH`. Set up runtimes before the action and keep the frozen install after it.

Checked Python installs [restrict source builds](install-hooks.md#python-source-builds)
by default. This is not a sandbox for untrusted Python installs. The
lockfile gate itself does not run package resolution.

### Inputs

| Input | Default | What it does |
|---|---|---|
| `version` | required | the release to install, such as `v1.2.3`. Scanning and shims require `v0.1.1` or newer: the attestation of `v0.1.0` does not name its tag, so the install check refuses it |
| `release-origin` | GitHub releases | optional release mirror. The archive must still pass provenance verification |
| `path` | `.` | a directory or a lockfile to scan when `lockfiles` is unset |
| `lockfiles` | unset | comma-separated exact lockfile paths, with no separator spaces. Overrides `path` |
| `scan` | `true` | run the gate; `false` is setup-only and produces no verdict |
| `strict` | `true` | refuse unknown verdicts in the scan and shims, and skipped entries in the scan |
| `max-age` | the CLI default, `2h` | maximum database age for the scan and shims. Do not raise it to pass |
| `exceptions` | `off` | `base` uses the protected default-branch policy for eligible pull request and push events |
| `shims` | `false` | install the shims and put them first on `PATH` |
| `fatal-severity` | `high` | with `shims`: `critical`, `high`, `medium`, `low` or `none`, the lowest severity of an unsuppressed vulnerability that refuses an install. The scan does not use severity |
| `cache` | `true` | keep the database directory in the Actions cache |

Boolean inputs accept only `true` or `false`. With `scan: false`, the action installs the CLI only. If you also set `shims: true`, it syncs the database and installs the shims. Neither setup-only mode is a gate, and the job summary records that no verdict was produced.

The action supports Linux and macOS runners.

### Outputs

| Output | What it holds |
|---|---|
| `report` | path of the [JSON v2 report](reference.md#json-report) of the scan |
| `exit-code` | `0` clean, `1` a finding, `2` no answer |
| `packages`, `vulnerable`, `malware`, `unknown` | the `summary` counts of the report |
| `version` | the release that was installed |

The step also writes a job summary with the counts, findings by severity, applied exceptions with scope, reason, expiry and source, and what the scan skipped. For an active malware finding it also says what to check next. Keep the report as an artifact:

```yaml
- id: fastvuln
  uses: NSXBet/fastvuln@<commit of the v1.2.3 tag>
  with:
    version: v1.2.3
# actions/upload-artifact v4.6.2
- uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
  if: always()
  with:
    name: fastvuln-report
    path: ${{ steps.fastvuln.outputs.report }}
```

### The database cache

The cache key includes the runner and UTC day, plus a hash of the workflow name, CLI version and stream origin. GitHub scopes caches by ref, not by workflow. The action uses only exact hits from its own ref or the default branch. It skips caching for pull requests targeting any other branch.

The cache action uses the job's separate Actions runtime token. This example does not need `actions: write` on `GITHUB_TOKEN`. That permission allows Actions API writes and does not grant `contents: write`.

Before a scan or shim setup, fastvuln fetches the pointer and manifest from the origin. It checks for rollback and reuses cached files only if they match that manifest. A failed verification or sync discards the local copy and stops the action without producing a verdict, even if the cached copy is still fresh. Set `cache: false` to start with an empty database directory each time.

Use `pull_request` with `permissions: contents: read`. If you use `pull_request_target`, do not check out or run pull request code before the gate. That event may have a write token and access to secrets. It does not enable base exceptions.

Run the same job on a schedule, not only on pull requests: a dependency that was clean yesterday can match an advisory published today. Make it a required status check: a gate nobody is required to pass protects nothing. Also require review for changes under `.github/workflows`, because a pull request can change the workflow that runs the gate.

## Other CI systems

Set `FASTVULN_INSTALLER_COMMIT` to the full commit SHA of the release you reviewed and `FASTVULN_INSTALLER_SHA256` to the SHA-256 of `install.sh` from that reviewed checkout. Store both in trusted CI configuration. Do not compute the expected digest from the download you are about to run.

```sh
set -eu
commit=${FASTVULN_INSTALLER_COMMIT:?}
case $commit in *[!0-9a-f]*) exit 1 ;; esac
test "${#commit}" -eq 40
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
base=https://raw.githubusercontent.com/NSXBet/fastvuln
curl -fsSL "$base/$commit/install.sh" -o "$tmp/install.sh"
printf '%s  %s\n' "${FASTVULN_INSTALLER_SHA256:?}" "$tmp/install.sh" \
  > "$tmp/installer.sha256"
shasum -a 256 -c "$tmp/installer.sha256"
FASTVULN_VERSION=v1.2.3 sh "$tmp/install.sh"
export PATH="$HOME/.local/bin:$PATH"

fastvuln sync --revalidate --trigger ci
: > "$tmp/policy.toml"
fastvuln scan --strict --json --policy "$tmp/policy.toml" \
  --lockfile bun.lock > fastvuln.json

test ! -e bun.lockb
test ! -L bun.lockb
bun install --frozen-lockfile
```

The pinned digest verifies the installer. By default the standalone installer checks the archive against the release's checksum for download integrity, which is not independent proof of its provenance. The GitHub Action verifies the archive's build attestation.

Keep `fastvuln.json` as a build artifact. If you cache `FASTVULN_CACHE_DIR`, restore only caches your pipeline wrote. The required sync checks the origin before the scan and can reuse matching files. Run the job on a schedule and make it a required check, as above.

## Reading a failure

| Exit | Typical cause | Fix |
|---|---|---|
| `1` | a dependency matches an advisory or a malware report | upgrade it; the report names the advisory ids and aliases, and `https://osv.dev/vulnerability/<id>` gives the fixed versions |
| `2`, database `stale` | the sync failed, or the publisher stopped | read `sync.error` or `database.last_error` in the report; do not raise `--max-age` to make it pass |
| `2`, reason `no_database` | the database has no shard for an ecosystem in your lockfiles | sync a stream that publishes it |
| `2`, `skipped` entries | under `--strict`, a range instead of a pin, or a lockfile that did not parse | pin the dependency, fix the lockfile |

## When CI catches what a laptop did not

A pull request that changes a lockfile can fail a gate the author's machine never complained about. What that means depends on who pushed it and what the finding is.

| Who pushed | Finding | What it means | What to do |
|---|---|---|---|
| one of your developers | malware | the lockfile alone does not show whether the package ran | investigate exposure and contain affected machines |
| someone you do not know | anything, malware above all | it may be deliberate | do not merge, do not run the branch with secrets, report the package |
| one of your developers | vulnerability | the pinned version is affected | upgrade it and check that local guards are working |

**A developer's pull request with malware.** Find out whether an install ran on each developer or CI machine while generating the lockfile or after the package entered the lockfile. Check shell history, CI logs and `git log` for the lockfile. The advisory publication date does not rule out exposure, even if it came after the lockfile commit.

Check whether the install reached the package or was blocked. `fastvuln stats --events --since 168h` lists recent check events with timestamps, triggers, exit codes and finding counts; the event log keeps no advisory IDs, so take those from the job log or the report. `fastvuln status` shows the current database age and the last sync. Missing check records do not prove that nothing ran.

If an install could have run the package and you cannot rule out execution, isolate the affected machine and rotate credentials it could access, including registry tokens, cloud keys, SSH keys and CI secrets. If the evidence shows no install reached the package on a machine, the lockfile finding alone is not evidence that machine was exposed.

For vulnerability advisories only, compare the publication date with earlier checks to see why they may not have reported the finding. A malware finding is never benign based on its publication date.

**A pull request from someone you do not know.** A fork, a new contributor, or a dependency bump nobody asked for: assume it may be deliberate. Do not merge it. Do not run its code with secrets: the gate itself needs none, so run it on `pull_request`, never `pull_request_target`, and keep the install and the tests of a fork out of any job that holds secrets. Report the package to the registry it came from.

The [install hooks and shims](install-hooks.md) help catch packages during supported local installs. The CI gate checks the frozen install's lockfile independently of what happened on the developer's machine.
