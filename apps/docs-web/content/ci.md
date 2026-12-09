---
title: CI gate
description: Fail a pull request on a known vulnerability, a reported malicious package, or a missing answer, before anything is installed.
group: Guides
order: 2
icon: workflow
---

# CI gate

Put the gate before the install. `fastvuln scan` reads the lockfiles in the repository (`bun.lock`, `package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `requirements.txt` and the others the [security guide](security.md#10-know-what-is-not-checked) lists) and needs nothing installed: no `node_modules`, no virtualenv, no `bun install`. So the job can refuse a dependency before any package code runs on the runner. An install script, a `postinstall` hook or a `setup.py` has not run when the job fails, because the install step never started.

That order is the point of the gate. A scan after `bun install`, `npm ci`, `pnpm install`, `uv sync` or `pip install` still fails the job, but the malicious package has already run, with the runner's network and whatever secrets the job holds.

```sh
fastvuln scan --strict --sync .
```

| Flag | Why |
|---|---|
| `--strict` | an unknown verdict or a skipped entry (a range in `requirements.txt`, an ecosystem fastvuln does not support) exits `2` instead of `0` |
| `--sync` | download the database first when the job has none, or bring it up to date; a sync that fails leaves the scan to answer from what is installed, and a stale database then exits `2` |
| `--json` | keep the report as a build artifact; it follows the [JSON schema](reference.md#json-report) and says whether the scan synced |

The default `--max-age` of 2 hours already suits a gate: the publisher confirms the database every 10 minutes while it is healthy. Do not raise it to make a stale database pass.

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

List the exact lockfiles your frozen install consumes, relative to the checkout. The Bun example requires `bun.lock` and rejects the legacy binary lockfile. For multiple installs, separate paths with commas, for example `web/bun.lock,api/uv.lock`. A lockfile found as a symlink is reported as unreadable, not silently skipped.

When the gate exits non-zero the step fails, the job stops, and the install step is skipped.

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

With `shims: true` the gate still runs first. The action also installs the [shims](install-hooks.md#shims-instead-of-aliases) and puts their directory first on `PATH`, so every `npm`, `pip`, `pip3` and `uv` command in the later steps of the job is checked before it installs: the lockfile gate protects the merge, the shims protect installs the lockfile does not describe, such as a `pip install` in a script. Malware is always refused, and so is a vulnerability at or above `fatal-severity` (default `high`). The shims check an [allowlist of commands](install-hooks.md#what-a-wrapper-checks-and-what-it-lets-through) and not Bun or pnpm, which have their own [hooks](install-hooks.md); the gate before the install covers those.

Put the action after `setup-node` and `setup-python`: each of them adds its own tool directory to `PATH` when it runs, and the last one added comes first, ahead of the shims. The gate still comes before the install step.

### Inputs

| Input | Default | What it does |
|---|---|---|
| `version` | required | the release to install, such as `v1.2.3` |
| `path` | `.` | a directory or a lockfile to scan when `lockfiles` is unset |
| `lockfiles` | unset | comma-separated exact lockfile paths, with no separator spaces. Overrides `path` |
| `scan` | `true` | run the gate; `false` is setup-only and produces no verdict |
| `strict` | `true` | pass `--strict` |
| `max-age` | the CLI default, `2h` | pass `--max-age`; do not raise it to pass |
| `shims` | `false` | install the shims and put them first on `PATH` |
| `fatal-severity` | `high` | with `shims`: `critical`, `high`, `medium`, `low` or `none`, the lowest severity of a vulnerability that refuses an install. The scan does not use it: it fails on any finding |
| `cache` | `true` | keep the database directory in the Actions cache |

Boolean inputs accept only `true` or `false`. With `scan: false`, the action installs fastvuln, syncs the database and optionally installs the shims. It is not a gate, and the job summary records that no verdict was produced.

The action supports Linux and macOS runners.

### Outputs

| Output | What it holds |
|---|---|
| `report` | path of the JSON report of the scan |
| `exit-code` | `0` clean, `1` a finding, `2` no answer |
| `packages`, `vulnerable`, `malware`, `unknown` | the `summary` counts of the report |
| `version` | the release that was installed |

The step also writes a job summary: the counts, the findings by severity with their advisory ids, what the scan skipped, and, when a finding is malware, what to check next. Keep the report as an artifact:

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

The cache key includes the workflow, runner, CLI version, stream origin and UTC day. The action uses only exact hits from its own ref or the default branch. It skips caching for pull requests targeting any other branch.

Before a scan or shim setup, fastvuln fetches the pointer and manifest from the origin. It checks for rollback and reuses cached files only if they match that manifest. A failed sync stops the action without producing a verdict, even if the cached copy is still fresh. Set `cache: false` to start with an empty database directory each time.

Do not run the gate under `pull_request_target`. It runs with the secrets and the write token of your repository, and a workflow that then checks out the pull request is running a stranger's code with them. The gate needs no secrets: use `pull_request` with `permissions: contents: read`.

Run the same job on a schedule, not only on pull requests: a dependency that was clean yesterday can match an advisory published today. Make it a required status check: a gate nobody is required to pass protects nothing. Also require review for changes under `.github/workflows`, because a pull request can change the workflow that runs the gate.

## Other CI systems

Install the CLI by hand, with the same order: the install of fastvuln, the gate, then the install of your dependencies.

```sh
# 1. fastvuln: a release you reviewed, checked against its checksums.txt
base=https://raw.githubusercontent.com/NSXBet/fastvuln
curl -fsSL "$base/v1.2.3/install.sh" | FASTVULN_VERSION=v1.2.3 sh
export PATH="$HOME/.local/bin:$PATH"

# 2. the gate: any non-zero exit stops the job
fastvuln scan --strict --sync --json . > fastvuln.json

# 3. only now the install
bun install --frozen-lockfile
```

Let the job stop at the first non-zero exit (`set -e`, which most CI systems use by default). Pin the version: the install script and the binary then both come from that tag. Keep `fastvuln.json` as a build artifact.

Caching the database directory (`FASTVULN_CACHE_DIR`) saves the download; `--sync` still asks the stream when the cached copy is stale or its last poll is older than 10 minutes. Restore only caches this pipeline wrote, run `fastvuln sync --verify` after the restore, and see the [security guide](security.md#6-pin-the-binary-the-hooks-run) for what that does and does not prove. Run the job on a schedule and make it a required check, as above.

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
| one of your developers | malware | the package may be installed, and may have run, on their machine | treat the machine as possibly compromised; check it; rotate credentials |
| someone you do not know | anything, malware above all | it may be deliberate | do not merge, do not run the branch with secrets, report the package |
| one of your developers | a vulnerability, or malware reported after they installed | the advisory is newer than their install, or they had no guard or a stale database | upgrade, and check the guard |

**A developer's pull request with malware.** The lockfile names a version that fastvuln knows as a malicious package. The developer got it from an install, most likely on their own machine, and an install runs the package's scripts. Until shown otherwise, treat that machine as possibly compromised. Check:

- whether the lockfile change came from an install that ran there (`git log` on the lockfile, the shell history, the CI logs of earlier branches);
- whether fastvuln was guarding installs on that machine. `fastvuln stats --since 168h` lists the local checks by trigger (`install:npm`, `install:bun`, `install:pnpm`, `cli`, `timer`), with their exit codes and the advisory ids they found; no `install:` check around the time of the install means nothing was checking. `fastvuln status` shows the age of the data and the last sync. `which npm` prints the shim directory when the [shims](install-hooks.md#shims-instead-of-aliases) are on `PATH`, and `fastvuln hook install` sets up the pnpm and Poetry hooks;
- and, if the package ran, rotate the credentials that machine can reach: registry tokens, cloud keys, SSH keys, and the CI secrets the developer can read.

**A pull request from someone you do not know.** A fork, a new contributor, or a dependency bump nobody asked for: assume it may be deliberate. Do not merge it. Do not run its code with secrets: the gate itself needs none, so run it on `pull_request`, never `pull_request_target`, and keep the install and the tests of a fork out of any job that holds secrets. Report the package to the registry it came from.

**The benign case.** The advisory or the malware report may have been published after the developer installed, or the developer may have no local guard, or one with a stale database. A vulnerability finding, as opposed to malware, is usually this. To tell: the report carries the advisory id, and `https://osv.dev/vulnerability/<id>` shows when it was published. Compare that date with the commit that changed the lockfile. A report published after the commit is the benign case: upgrade the package. One published before it means the developer's machine was not guarding the install.

This is why both guards are needed. The [install hooks and shims](install-hooks.md) check a package before it is installed on a laptop, which is when it runs; the CI gate checks the lockfile before it is merged, which is the check nobody can skip. Without the first, a malicious package runs on a developer's machine before CI sees it. Without the second, an install that bypassed the first reaches `main`.
