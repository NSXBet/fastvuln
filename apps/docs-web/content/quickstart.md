---
title: Quick start
description: Install the CLI, sync the database, check a version and scan a lockfile.
group: Start
order: 1
icon: rocket
---

# Quick start

Two commands do the work: `fastvuln sync` downloads the database once, and `fastvuln check` or `fastvuln scan` answer from it without the network.

## Install

There is no tagged release yet. Build the CLI from source with Go 1.25:

```sh
git clone https://github.com/NSXBet/fastvuln
cd fastvuln
go build -o fastvuln ./apps/cli/cmd/fastvuln
sudo install fastvuln /usr/local/bin/   # or anywhere on your PATH
```

Release archives for Linux, macOS and Windows (amd64 and arm64) come with the first tag, with a `checksums.txt` beside them.

## Sync the database

```sh
fastvuln sync
```

The first run downloads the bundle from the public stream (`ghcr.io/nsxbet/fastvuln-bundle:current`) into your user cache directory; `FASTVULN_CACHE_DIR` or `--cache-dir` moves it. Later runs ask the stream at most once an hour, and only download when the bundle changed. If a sync fails, the previous database keeps answering.

A database the publisher has not confirmed for 2 hours is stale, and a stale database is no answer. To keep it current without thinking about it, sync in the background:

```sh
fastvuln service install   # a systemd user timer or a launchd agent, every 10 minutes
fastvuln status            # how old the data is, and when this machine last synced
```

Without a stream, build the database yourself from the public OSV dumps (about 20 seconds for npm, PyPI and Go):

```sh
fastvuln sync --from-osv --ecosystems npm,PyPI,Go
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

A reported malicious package is its own kind, listed first. Each line is the kind, the severity and the advisory id; malware records carry no severity score, hence `unknown`:

```text
$ fastvuln check npm flatmap-stream 0.1.1
npm flatmap-stream@0.1.1: vulnerable
  malware unknown MAL-2025-20690
  vuln critical GHSA-mh6f-8j2x-4483
  vuln critical GHSA-9x64-5r7x-2q53
```

The exit code is the verdict: `0` clean, `1` vulnerable or malicious, `2` no answer. See [exit codes](reference.md#exit-codes).

## Scan a project

```sh
fastvuln scan .            # every lockfile under the directory
fastvuln scan bun.lock     # or one lockfile
```

`scan` reads `package-lock.json`, `bun.lock`, `pnpm-lock.yaml`, `yarn.lock`, `go.mod`, `uv.lock`, `poetry.lock` and pinned lines of `requirements.txt`. A lockfile it cannot parse is reported and makes the exit code `2`; the rest of the tree is still read.

## Protect installs

Check every package before your package manager installs it:

```sh
fastvuln hook install pnpm               # pnpm: a global pnpmfile
fastvuln hook install poetry             # Poetry: a plugin
alias npm="fastvuln npm" pip="fastvuln pip" uv="fastvuln uv"
```

Bun has its own [scanner](bun.md). Each hook syncs first when the database is due, refuses malware and high or critical vulnerabilities, and refuses to install on a missing or stale database. See [Install hooks](install-hooks.md).

## Read the result as JSON

```sh
fastvuln scan --json . > report.json
```

The report follows a [versioned schema](reference.md#json-report): one result per package, advisories that alias each other grouped, malware never hidden behind a vulnerability, and how fresh the database was.

## Next

- Turn it into a gate: [CI](ci.md).
- Block installs: [install hooks](install-hooks.md) and the [Bun scanner](bun.md).
- Keep the database current and watch it: [Keep the database fresh](freshness.md).
- Before you rely on it: the [security guide](security.md).
