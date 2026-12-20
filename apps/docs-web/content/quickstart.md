---
title: Quick start
description: Install the CLI, sync the database, check a version and scan a lockfile.
group: Tutorial
order: 1
icon: rocket
---

# Quick start

Two commands do the work: `fastvuln sync` downloads the database once, and `fastvuln check` or `fastvuln scan` answer from it without the network.

## Install

Pick one way to get the `fastvuln` binary.

The install script, for Linux and macOS. It downloads the release binary for your machine, checks it against the `checksums.txt` of the release and puts it in `~/.local/bin`:

```sh
curl -fsSL \
  https://raw.githubusercontent.com/NSXBet/fastvuln/main/install.sh | sh
```

mise (the [mise guide](mise.md) protects a whole project from its `mise.toml`):

```sh
mise use -g github:NSXBet/fastvuln
```

npm, on every platform including Windows (or run it once with `bunx fastvuln ...` or `npx fastvuln ...`):

```sh
npm install -g fastvuln
```

Go 1.26 or later:

```sh
go install github.com/NSXBet/fastvuln/apps/cli/cmd/fastvuln@latest
```

The install script reads three variables: `FASTVULN_VERSION` (a tag such as `v1.2.3`; the latest by default), `FASTVULN_INSTALL_DIR` (`~/.local/bin` by default) and `FASTVULN_RELEASES` (a mirror of the releases URL). Release archives for Linux, macOS and Windows (amd64 and arm64) have a `checksums.txt` beside them.

Hooks and the background service installed through `bunx` or `npx` copy the binary to the config directory, so they keep working after the npm cache is cleaned. Run the install command again after you upgrade.

## Sync the database

```sh
fastvuln sync
```

The first run downloads the bundle from the stream (`ghcr.io/nsxbet/fastvuln-bundle:current`) into your user cache directory; `FASTVULN_CACHE_DIR` or `--cache-dir` moves it. While the stream is private, a pull needs a GitHub token with `read:packages` that can read it: the CLI tries `GH_TOKEN`, `GITHUB_TOKEN`, then your `gh` login, and sends them to ghcr.io only. Later runs ask the stream at most once an hour, and only download when the bundle changed. If a sync fails, the previous database keeps answering.

A database the publisher has not confirmed for 2 hours is stale, and a stale database is no answer. To keep it current without thinking about it, sync in the background, with a systemd user timer on Linux and a launchd agent on macOS:

```sh
fastvuln service install   # a sync every 10 minutes
fastvuln status            # how old the data is, and the last sync
```

Without a stream, build the database yourself from the public OSV dumps (about 20 seconds for npm, PyPI and Go; Packagist adds a little):

```sh
fastvuln sync --from osv --ecosystems npm,PyPI,Go,Packagist
```

## Check one version

```sh
fastvuln check npm lodash 4.17.20
```

```text
npm lodash@4.17.20: vulnerable
  vuln high GHSA-35jh-r3h4-6jhm (aka CVE-2021-23337)
  vuln high GHSA-r5fr-rjxr-66jc (aka CVE-2026-4800)
  vuln medium GHSA-29mw-wpgm-hmr9 (aka CVE-2020-28500)
  vuln medium GHSA-xxjr-mmjv-4gpg (aka CVE-2025-13465)
```

A reported malicious package is its own kind, listed first. Each line is the kind, the severity, the advisory id and its osv.dev link (left out of these samples); a malware record carries no severity score of its own, hence `unknown`, unless it is grouped with an advisory that has one: the group shows the worst severity:

```text
$ fastvuln check npm flatmap-stream 0.1.1
npm flatmap-stream@0.1.1: vulnerable
  malware unknown MAL-2025-20690
  vuln critical GHSA-mh6f-8j2x-4483
  vuln critical GHSA-9x64-5r7x-2q53
```

The exit code is the verdict: `0` clean, `1` vulnerable or malicious, `2` no answer. See [exit codes](reference.md#exit-codes). For a script, `--json` prints the same answer as a [report](#read-the-result-as-json).

## Scan a project

```sh
fastvuln scan .            # every lockfile under the directory
fastvuln scan bun.lock     # or one lockfile
```

`scan` reads `package-lock.json`, `bun.lock`, `pnpm-lock.yaml`, `yarn.lock`, `go.mod`, `uv.lock`, `poetry.lock`, pinned lines of `requirements.txt` and `composer.lock`. A lockfile it cannot parse is reported and makes the exit code `2`, unless a finding elsewhere makes it `1`; the rest of the tree is still read.

## Protect installs

Check packages before your package manager installs them:

```sh
fastvuln hook install pnpm     # pnpm: a global pnpmfile
fastvuln shims install         # npm, uv and pip: shims for your PATH
fastvuln hook install poetry   # Poetry: a plugin
fastvuln hook install composer # Composer: a plugin
```

Bun has its own [scanner](bun.md). `shims install` prints the line that puts the shims on your `PATH`. Each hook syncs first when the database is due, refuses malware and high or critical vulnerabilities, and refuses to install on a missing or stale database. See [Install hooks](install-hooks.md).

## Read the result as JSON

For a script, add `--json` to `check` or `scan`. The report goes to stdout and the exit code stays the verdict:

```sh
fastvuln check --json npm lodash 4.17.20 | jq -r '.results[0].verdict'
```

```text
vulnerable
```

```sh
fastvuln scan --json . > report.json
```

To check many versions in one run, pipe a JSON array to `fastvuln check --stdin`: each item is `{"ecosystem", "name", "version"}`, and the answer is the same report.

The report follows a [versioned schema](reference.md#json-report): one result per package, advisories that alias each other grouped, malware never hidden behind a vulnerability, and how fresh the database was.

## Next

- Turn it into a gate that runs before the install: [CI](ci.md).
- Block installs: [install hooks](install-hooks.md) and the [Bun scanner](bun.md).
- Keep the database current and watch it: [Keep the database fresh](freshness.md).
- Before you rely on it: the [security guide](security.md).
