---
title: Install hooks
description: Check packages before bun, pnpm, npm, uv, Poetry or pip installs them, and what each hook does not cover.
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
| npm | a wrapper that checks, then runs the real tool | `fastvuln npm …`, or the [shims](#shims-instead-of-aliases) |
| uv | the same wrapper | `fastvuln uv …`, or the shims |
| Poetry | a Poetry plugin around the installer | `fastvuln hook install poetry` |
| pip | the same wrapper | `fastvuln pip …`, or the shims |

Every hook checks the packages about to be installed before they are installed in the project, syncs the database first when it is due, and records the check in the [metrics log](freshness.md#metrics). Bun downloads and extracts packages into its cache before it asks the scanner; a refused package is in the cache, not in `node_modules`.

<Diagram name="install-check" title="What happens on an install" />

## The policy

| Finding | Effect |
|---|---|
| Reported malicious package (OpenSSF `MAL-*`) without an exact exception | install refused |
| Vulnerability at or above `FASTVULN_FATAL_SEVERITY` (default `high`) | install refused |
| Vulnerability below it (`low` or `medium` by default), or one whose advisory has no severity | printed as a warning; the install goes on |
| No database, or one without the ecosystem | install refused: run `fastvuln sync` |
| OSV database older than its max age (2 hours), after the sync in front of the check | install refused; `FASTVULN_ALLOW_STALE=1` turns it into a warning |
| `fastvuln` missing, failing or too slow | install refused: the hooks fail closed |

You choose where the line is. The default refuses `high` and `critical` because most dependency trees carry a low or medium advisory somewhere, and a hook that refuses every install gets removed. To refuse more, set the threshold where your shell and CI start:

```sh
export FASTVULN_FATAL_SEVERITY=low   # or medium, high, critical, none
```

`low` refuses every unsuppressed vulnerability that has a severity. `none` refuses only unsuppressed malware. A vulnerability without a severity score is printed at every setting unless it is suppressed. The [CI gate](ci.md) is stricter: `fastvuln scan` exits 1 on any unsuppressed finding, whatever its severity.

Git, URL, `file:` and directory dependencies have no registry version to look up, so they are not checked. An unknown verdict passes by default. The wrappers and Bun scanner warn, including when a suppression leaves an unknown result. Set `FASTVULN_STRICT=1` to refuse unknowns in those integrations. The [CI gate](ci.md) uses `--strict` by default.

### Exceptions

Use an exception to accept one advisory without turning off the check. Keep project exceptions in `.fastvuln.toml` at the repository root and review changes as you would code. A merged exception applies to any later dependency change that matches it, even if the exception and dependency were added in separate pull requests. Scope vulnerabilities to the package and version whenever possible. Write down why the finding is safe to accept and who reviewed it. Replace the example date with your review deadline.

```toml
[[exceptions]]
id = "GHSA-abcd-1234-wxyz"
ecosystem = "npm"
package = "example"
version = "1.2.3"
reason = "Confirmed the advisory does not apply to our use."
expires = "2027-01-15"
added_by = "Dependency review team"
```

- The advisory ID, a non-blank reason and an expiry date are required. The optional `added_by` field is free text.
- A vulnerability can use only its ID. Malware requires its exact advisory ID, ecosystem, package and version. Ecosystem and version match literally. Package names follow the ecosystem's lookup rules, including PyPI normalization and npm case sensitivity. Ranges, globs and advisory aliases do not match.
- Expiry is at midnight UTC **at the start** of the given date. The date can be at most 180 calendar days ahead. Expired exceptions are reported and no longer suppress anything, even if the clock moves back during a check session.
- Machine exceptions go in the user config directory at `fastvuln/policy.toml` (for example, `~/.config/fastvuln/policy.toml` on Linux). If more than one active entry matches, project entries take precedence, then file order. Use `--policy FILE` to load only the named file, or `--no-project-policy` to ignore project policy while keeping machine policy. `FASTVULN_POLICY` is ignored whether unset, empty, or populated.
- Policy files must be regular files at most 64 KiB. A policy file cannot itself be a symlink, and an explicitly selected file must exist.
- `check` and the install hooks look for the project file from the working directory. `scan` starts from the scanned directory or the lockfile's parent. Outside a Git checkout, fastvuln uses the nearest ancestor with a project policy.
- With multiple `--lockfile` arguments, project policy applies only if every lockfile resolves to the same policy path. Machine policy still applies unless `--policy` selects a file.

A standalone [Bun scanner](bun.md#exceptions-in-ci) in CI uses `.fastvuln.toml` from the checked-out revision by default. The action's gate and shims do not change that. Set `FASTVULN_NO_PROJECT_POLICY=1 bun install` in the trusted job to ignore checkout exceptions and keep only machine policy.

```sh
fastvuln policy check
fastvuln policy list --json
fastvuln scan --schema-version 2 .
```

`policy check` validates the files without a database. Invalid policy is no answer (exit 2). `policy list` shows active and expired entries with signed days left. Suppressed findings do not contribute to the exit code, and do not hide other findings or a stale database. An advisory range that could not be evaluated still makes the result unknown if all its other matches are suppressed. The [v2 JSON report](reference.md#json-report) keeps the suppressed findings, reasons and expiry dates for review.

## Pair it with a minimum release age

fastvuln refuses what an advisory already names. A package published an hour
ago has no advisory yet: in the npm worms of 2025 and 2026 the malicious
versions ran before any record of them existed. Every manager fastvuln hooks
can also refuse versions younger than an age you set, which covers that
window. Turn it on next to fastvuln; the two do not overlap.

| Manager | Setting |
|---|---|
| Bun | [`install.minimumReleaseAge`](https://bun.com/docs/runtime/bunfig#install-minimumreleaseage) in `bunfig.toml` |
| pnpm | [`minimumReleaseAge`](https://pnpm.io/settings#minimumreleaseage), in minutes; pnpm 11 defaults to 1440 but falls back to a younger version unless you set it yourself |
| npm | [`min-release-age`](https://docs.npmjs.com/cli/v11/using-npm/config#min-release-age) |
| Yarn | [`npmMinimalAgeGate`](https://yarnpkg.com/configuration/yarnrc#npmMinimalAgeGate) |
| uv | [`exclude-newer`](https://docs.astral.sh/uv/reference/settings/#exclude-newer), with a relative duration |
| Poetry | [`solver.min-release-age`](https://python-poetry.org/docs/configuration/) |
| pip | [`--uploaded-prior-to`](https://pip.pypa.io/en/stable/cli/pip_install/) |

An age gate delays a security fix by the same age: when fastvuln refuses a
vulnerable version and the fixed one is younger than the gate, exclude that
package from the gate (each manager has an exclude list) rather than turning
either off.

Aikido can add malware findings, but does not replace the required OSV database. Missing, stale or failed feed data warns.

## pnpm

```sh
fastvuln hook install pnpm
```

This writes `pnpmfile.cjs` to `~/.config/fastvuln/` (your user config directory) and points pnpm's `global-pnpmfile` setting at it, so every project on the machine is covered. It works with pnpm 10, 11 and 12. If pnpm already loads another global pnpmfile, the command refuses: merge the hooks by hand (`fastvuln hook print pnpm` prints the file) or replace it with `--force`.

The hook starts one `fastvuln check --serve` process for the whole install and asks it package by package: about 14 µs a package once the process is up. It checks the lockfile in `preResolution`, so `pnpm install --frozen-lockfile` is covered, and every manifest pnpm resolves from the registry in `readPackage`, before anything is written to `node_modules`.

`pnpm install --ignore-pnpmfile` skips it. Remove it with `fastvuln hook uninstall pnpm`.

## npm, uv and pip

npm, uv and pip have no hook a plugin can use, so fastvuln wraps them:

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
# the line `shims install` prints; the directory differs on macOS
export PATH="$HOME/.config/fastvuln/shims:$PATH"
```

`fastvuln shims install` links `npm`, `pip`, `pip3` and `uv` in that directory to the fastvuln binary. Run as one of them, fastvuln checks, then runs the real tool found further down `PATH`. `fastvuln shims uninstall` removes the links, and `fastvuln shims print` shows the directory and the snippets. To set it up for a whole project, see [Use it with mise](mise.md). Not on Windows yet.

It is built to cost almost nothing:

- A command that installs nothing (`npm run`, `uv lock`, `pip list`) is handed to the real tool at once, replacing the fastvuln process: about 2 ms.
- When the install comes from a current lockfile (`npm ci`, `npm install` with a lockfile newer than `package.json`, `uv sync` and `uv run` with a current `uv.lock`, or `--frozen`/`--locked`), the lockfile is checked in process: about 3 ms on top of the tool.
- Otherwise the tool resolves first without installing (`npm install --package-lock-only --ignore-scripts`, `uv lock` or `uv add --no-sync`, `pip install --dry-run --report`, `uv pip install --dry-run`), then the real command runs. Files the resolution rewrote (`package.json`, the lockfile, `pyproject.toml`) are put back when the install is refused.

### What a wrapper checks, and what it lets through

A wrapper knows a fixed list of commands that install. It does not guess: any other command goes to the real tool unchanged, with your arguments and your configuration. The real tool also does the resolving, so your registry, `.npmrc`, index URLs and proxies apply to the check exactly as they apply to the install.

| Tool | Checked | Not checked |
|---|---|---|
| npm | `install` and its aliases (`i`, `add`, ...), `ci`, `update`, `install-test`, `install-ci-test`, with or without `-g` | `npx` and `npm exec`, `npm init` and `npm create`, `npm audit fix`, `npm dedupe`, `npm link`, `npm rebuild` |
| pip | `pip install` | `pip download`, `pip wheel`, and `python -m pip`, which never starts the wrapper |
| uv | `uv sync`, `uv run`, `uv add`, `uv pip install`, `uv pip sync` | `uvx` and `uv tool`, `uv run --with`, `uv run` on a script with inline dependencies, `uv build` |

::: warning Gap
The list is an allowlist, so a command that installs and is not on it is not checked. Yarn has no hook at all. A tool started by its full path, or through another launcher (`python -m pip`, `corepack`), does not go through a wrapper or a shim. Treat the wrappers as a guard for the everyday commands, and keep the [CI gate](ci.md) on the lockfile as the check that cannot be skipped.
:::

::: warning Gap
For Python, finding out what would be installed can run package code. `pip install --dry-run`, `uv lock` and `uv pip install --dry-run` build a source distribution to read its metadata when the package has no wheel, and that runs its `setup.py` before fastvuln has an answer (checked with pip 26.2 and uv 0.13). Packages that ship wheels are not affected, and npm resolves without running scripts.
:::

## Poetry

```sh
fastvuln hook install poetry
```

This adds a small plugin to Poetry (`poetry self add`). It wraps Poetry's installer, which every command that installs goes through (`install`, `add`, `update`, `sync`), and checks the whole batch of packages to install or update in one call, before any of them is downloaded. Checked with Poetry 2.5. Remove it with `fastvuln hook uninstall poetry`.

## Settings

The hooks, the wrappers and the Bun scanner read the same variables.

| Variable | Default | Meaning |
|---|---|---|
| `FASTVULN_FATAL_SEVERITY` | `high` | `critical`, `high`, `medium`, `low` or `none`: unsuppressed vulnerabilities at or above it refuse the install |
| `FASTVULN_ALLOW_STALE` | off | `1` is the break-glass for a stale database: a warning instead of a refusal |
| `FASTVULN_MAX_AGE` | `2h` | how old the publisher's `verified_at` may be |
| `FASTVULN_STRICT` | off | `1` makes the wrappers and Bun scanner refuse unknown verdicts |
| `FASTVULN_SYNC` | on | `0` skips the sync in front of the check |
| `FASTVULN_SYNC_TIMEOUT` | `20s` | give up a slow sync and answer from the installed database |
| `FASTVULN_HOOK` | on | `0` skips the check for one command |
| `FASTVULN_BIN` | the binary that installed the hook | the `fastvuln` the hook runs |
| `FASTVULN_CACHE_DIR`, `FASTVULN_OCI_REPO` | | where the database lives, and the stream it syncs from |

Every hook was checked end to end against a local registry and index: `mise run e2e` installs a clean, a low, a high and a malicious package with each manager, against a fresh, a stale and a missing database, with a working and a failing sync.
