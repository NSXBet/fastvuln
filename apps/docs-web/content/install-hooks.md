---
title: Install hooks
description: Check every package before bun, pnpm, Poetry, npm, pip or uv installs it.
group: Guides
order: 3
icon: package-check
---

# Install hooks

A CI gate catches a bad dependency at merge time; an install hook catches it before it lands on a laptop or a build machine, which is when a malicious package runs its install scripts. fastvuln hooks into each package manager the way that manager allows, and applies one policy everywhere.

| Manager | Hook | Set up with |
|---|---|---|
| Bun | Bun's security scanner API | [`@nsxbet/fastvuln-bun-scanner`](bun.md) in `bunfig.toml` |
| pnpm | a global pnpmfile (`preResolution`, `readPackage`) | `fastvuln hook install pnpm` |
| Poetry | a Poetry plugin around the installer | `fastvuln hook install poetry` |
| npm, pip, uv | a wrapper that checks, then runs the real tool | `fastvuln npm …`, `fastvuln pip …`, `fastvuln uv …` |

Every hook checks the packages about to be installed before they are installed in the project, syncs the database first when it is due, and records the check in the [metrics log](freshness.md#metrics). Bun downloads and extracts packages into its cache before it asks the scanner; a refused package is in the cache, not in `node_modules`.

<Diagram name="install-check" title="What happens on an install" />

## The policy

| Finding | Effect |
|---|---|
| Reported malicious package (OpenSSF `MAL-*`) | install refused, always |
| Vulnerability at or above `FASTVULN_FATAL_SEVERITY` (default `high`) | install refused |
| Any other vulnerability | printed; the install goes on |
| No database, or one without the ecosystem | install refused: run `fastvuln sync` |
| Database older than its max age (2 hours), after the sync in front of the check | install refused; `FASTVULN_ALLOW_STALE=1` turns it into a warning |
| `fastvuln` missing, failing or too slow | install refused: the hooks fail closed |

Git, URL, `file:` and directory dependencies have no registry version to look up, so they are not checked. An unknown verdict (a version fastvuln cannot parse) passes; the [CI gate](ci.md) with `--strict` catches it.

## pnpm

```sh
fastvuln hook install pnpm
```

This writes `pnpmfile.cjs` to `~/.config/fastvuln/` (your user config directory) and points pnpm's `global-pnpmfile` setting at it, so every project on the machine is covered. It works with pnpm 10, 11 and 12. If pnpm already loads another global pnpmfile, the command refuses: merge the hooks by hand (`fastvuln hook print pnpm` prints the file) or replace it with `--force`.

The hook starts one `fastvuln check --serve` process for the whole install and asks it package by package: about 14 µs a package once the process is up. It checks the lockfile in `preResolution`, so `pnpm install --frozen-lockfile` is covered, and every manifest pnpm resolves from the registry in `readPackage`, before anything is written to `node_modules`.

`pnpm install --ignore-pnpmfile` skips it. Remove it with `fastvuln hook uninstall pnpm`.

## Poetry

```sh
fastvuln hook install poetry
```

This adds a small plugin to Poetry (`poetry self add`). It wraps Poetry's installer, which every command that installs goes through (`install`, `add`, `update`, `sync`), and checks the whole batch of packages to install or update in one call, before any of them is downloaded. Checked with Poetry 2.5. Remove it with `fastvuln hook uninstall poetry`.

## npm, pip and uv

npm, pip and uv have no hook a plugin can use, so fastvuln wraps them:

```sh
fastvuln npm install express
fastvuln pip install -r requirements.txt
fastvuln uv sync
```

The wrapper runs the real tool with the same arguments after checking what it is about to install. To use it without thinking about it, alias the tools in your shell:

```sh
alias npm="fastvuln npm" pip="fastvuln pip" uv="fastvuln uv"
```

### Shims instead of aliases

An alias covers only your interactive shell. A directory of shims covers scripts, `mise run` tasks and `mise exec` too:

```sh
fastvuln shims install
export PATH="$HOME/.config/fastvuln/shims:$PATH"   # the line `shims install` prints; the directory differs on macOS
```

`fastvuln shims install` links `npm`, `pip`, `pip3` and `uv` in that directory to the fastvuln binary. Run as one of them, fastvuln checks, then runs the real tool found further down `PATH`. `fastvuln shims uninstall` removes the links, and `fastvuln shims print` shows the directory and the snippets. To set it up for a whole project, see [Use it with mise](mise.md). Not on Windows yet.

It is built to cost almost nothing:

- A command that installs nothing (`npm run`, `uv lock`, `pip list`) is handed to the real tool at once, replacing the fastvuln process: about 2 ms.
- When the install comes from a current lockfile (`npm ci`, `npm install` with a lockfile newer than `package.json`, `uv sync` and `uv run` with a current `uv.lock`, or `--frozen`/`--locked`), the lockfile is checked in process: about 3 ms on top of the tool.
- Otherwise the tool resolves first without installing (`npm install --package-lock-only --ignore-scripts`, `uv lock` or `uv add --no-sync`, `pip install --dry-run --report`, `uv pip install --dry-run`), then the real command runs. Files the resolution rewrote (`package.json`, the lockfile, `pyproject.toml`) are put back when the install is refused.

`npm exec`/`npx`, `uv tool install`/`uvx` and `pip download` are passed through unchecked.

## Settings

The hooks, the wrappers and the Bun scanner read the same variables.

| Variable | Default | Meaning |
|---|---|---|
| `FASTVULN_FATAL_SEVERITY` | `high` | `critical`, `high`, `medium`, `low` or `none`: vulnerabilities at or above it refuse the install; malware always does |
| `FASTVULN_ALLOW_STALE` | off | `1` is the break-glass for a stale database: a warning instead of a refusal |
| `FASTVULN_MAX_AGE` | `2h` | how old the publisher's `verified_at` may be |
| `FASTVULN_SYNC` | on | `0` skips the sync in front of the check |
| `FASTVULN_SYNC_TIMEOUT` | `20s` | give up a slow sync and answer from the installed database |
| `FASTVULN_HOOK` | on | `0` skips the check for one command |
| `FASTVULN_BIN` | the binary that installed the hook | the `fastvuln` the hook runs |
| `FASTVULN_CACHE_DIR`, `FASTVULN_OCI_REPO` | | where the database lives, and the stream it syncs from |

Every hook was checked end to end against a local registry and index: `make e2e` installs a clean, a low, a high and a malicious package with each manager, against a fresh, a stale and a missing database, with a working and a failing sync.
