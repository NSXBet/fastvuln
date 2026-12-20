---
title: Install hooks
description: Check packages before bun, pnpm, npm, uv, Poetry, Composer or pip installs them, and what each hook does not cover.
group: How-to guides
order: 3
icon: package-check
---

# Install hooks

A CI gate checks the selected lockfile before a later install step. An
install integration checks the versions it sees at a package manager's
install boundary. The [protection contract](protection-contract.md)
explains what each layer checks and what can run before it.

| Manager | Hook | Set up with |
|---|---|---|
| Bun | Bun's security scanner API | [`@nsxbet/fastvuln-bun-scanner`](bun.md) in `bunfig.toml` |
| pnpm | a global pnpmfile (`preResolution`, `readPackage`) | `fastvuln hook install pnpm` |
| npm | a wrapper that checks, then runs the real tool | `fastvuln npm …`, or the [shims](#shims-instead-of-aliases) |
| uv | the same wrapper | `fastvuln uv …`, or the shims |
| Poetry | a Poetry plugin around the installer | `fastvuln hook install poetry` |
| Composer | a Composer plugin on `pre-operations-exec` | `fastvuln hook install composer` |
| pip | the same wrapper | `fastvuln pip …`, or the shims |

When an integration checks package versions, it syncs the database first
if due and records the check in the [metrics log](freshness.md#metrics).
Bun may download and extract a refused package into its cache before it
asks the scanner.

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

Git, URL, `file:` and directory dependencies may be skipped without a
warning. With the proxy off, wrappers and the Bun scanner warn on
unknown verdicts, including those left after suppression. Setting
`FASTVULN_STRICT=1` refuses surfaced unknowns, not silent skips. pnpm and
Poetry do not implement that switch. The [CI gate](ci.md) is strict by
default and also refuses reported skipped lockfile entries.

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
| Composer | [`policy.cooldown`](https://getcomposer.org/doc/06-config.md#cooldown) |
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

This writes `pnpmfile.cjs` to your user config directory (`~/.config/fastvuln/` on Linux, `~/Library/Application Support/fastvuln/` on macOS) and sets pnpm's `global-pnpmfile` in both global config files pnpm reads: `rc`, read by pnpm 10, and `config.yaml`, read by pnpm 11 and 12. Both live in pnpm's config directory (`$XDG_CONFIG_HOME/pnpm`, else `~/.config/pnpm` on Linux and `~/Library/Preferences/pnpm` on macOS); other settings in them are kept. So every project on the machine is covered, whichever pnpm version it runs, including one pinned by Corepack. If pnpm already loads another global pnpmfile, the command refuses: merge the hooks by hand (`fastvuln hook print pnpm` prints the file) or replace it with `--force`.

The hook uses one `fastvuln check --serve` process per install. It checks
eligible versions in the wanted lockfile at `preResolution`, including
`pnpm install --frozen-lockfile`, and eligible registry manifests at
`readPackage`. In the refusal probes the package was not linked into
`node_modules`. The hook does not guard all fetches or local entries.

`pnpm install --ignore-pnpmfile` skips it. Remove it with `fastvuln hook uninstall pnpm`.

## npm, uv and pip

npm, uv and pip have no hook a plugin can use, so fastvuln wraps them:

```sh
fastvuln npm install express
fastvuln pip install -r requirements.txt
fastvuln uv sync
```

The wrapper checks the registry versions it finds in a selected lockfile
or plan before the final install. See the [command-specific limits](protection-contract.md#command-specific-limits).
Checked Python installs keep the same build restriction during both steps.
To use the wrappers without thinking about it, alias the tools in your shell:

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

`fastvuln shims install` links `npm`, `npx`, `pip`, `pip3`, `uv`, `uvx`, `pnpm`, `yarn`, `bun` and `poetry` to the fastvuln binary. Each shim finds the real tool further down `PATH`. The checks it adds depend on the tool and whether the proxy is enabled. `fastvuln shims uninstall` removes the links, and `fastvuln shims print` shows the directory and the snippets. To set it up for a whole project, see [Use it with mise](mise.md). Not on Windows yet.

If the directory already has an `npx`, `uvx`, `pnpm`, `yarn`, `bun` or `poetry` entry that fastvuln does not own, installation skips that entry and updates the other shims. Move the existing entry aside and rerun the install command to replace it.

A wrapper does not resolve for every command.

- A command outside the pre-check allowlist, such as `npm run` or
  `pip list`, does not get an advisory pre-check. Some uv commands still
  receive the build restriction.
- Frozen npm commands check the selected lockfile directly. Project
  commands run through `uv run` can also check a current lockfile.
- Otherwise the tool resolves first without installing. npm resolves with
  scripts disabled. pip and uv pip provide install plans. `uv sync` checks
  the selected dry-run plan and installs from the checked lockfile.
  `uv add` resolves without syncing first. Files the resolution rewrote
  are put back when the install is refused.

### What a wrapper checks, and what it lets through

A wrapper pre-checks a fixed list of commands. Other commands are not pre-checked,
but the opt-in proxy can check their downloads. The real tool does
the resolving, so your registry, `.npmrc`, index URLs and proxies apply
to the preview. Some uv commands get the build restriction even when
fastvuln does not check them for vulnerabilities.

| Tool | Pre-checked | Not pre-checked |
|---|---|---|
| npm | `install`, `i`, `add`, `ci`, `update`, `install-test` and `it`, `install-ci-test` and `cit`. For global installs, pass the package explicitly. Also `npx`, `npm exec`, and `npm init` or `npm create` with a registry initializer. | Bare `npm init`, `npm audit fix`, `npm dedupe`, `npm link`, `npm rebuild` |
| pip | `pip install` | `pip download`, `pip wheel`, and `python -m pip`, which never starts the wrapper |
| uv | `uv sync`, project `uv run`, `uv run --with` for registry requirements, `uv add` and `uv remove` when they sync, `uv pip install`, `uv pip sync`, `uvx` and `uv tool run` | Other `uv tool` commands, `uv build`, commands that only resolve or edit the lock |

Every checked, non-frozen local npm install previews, even if the
lockfile matches the root manifest. After the check, npm installs from
the judged lock with `npm ci`. This replaces the contents of
`node_modules` and can run root lifecycle scripts. For `npm install-test` and
`npm it`, fastvuln previews with `npm install` and runs the final install
and test with `npm install-ci-test`. An explicit frozen command, such
as `npm ci` or `npm install-ci-test`, does not need a preview. A checked
non-frozen `--package-lock-only` request stops after the preview.

With the pre-check enabled, an unresolved install returns exit 2.
Local installs need a `package.json` at the root npm selects, even
if a parent has one. Global installs need an explicit package the
scratch preview can check. Bare `npm install -g` is refused. npm
does not support a frozen global install, so that preview cannot
bind the final global tree.

The wrapper refuses unrecognized options before the npm subcommand
with exit 2. For example, put `--depth` after `install`. Modeled
leading options such as `-g` and `--location global` are allowed.
The wrapper uses npm 11's command names, aliases and unique
abbreviations to select the check. Use the full command name
if it refuses an ambiguous spelling.

When a global install names a package, an effective `location=global`
works like `-g`. Set it in npm configuration or pass it on either side
of the subcommand.
The npm wrapper refuses `--prefix`, `-C`, their other spellings, and
prefix overrides from the environment. Remove the override and run from
the target project directory. For checked local installs, the wrapper
asks npm for the effective root. If npm selects a workspace root above
the current member, fastvuln exits 2. Start at that root with
`--workspace` to select a member.

A preview must write a fresh lockfile, even when the final command uses
`--no-save`. Disabling the lockfile, through a flag such as
`--no-package-lock` or npm configuration, returns exit 2 before the
install. On refusal, or after a local `--no-save` replay exits, the
wrapper attempts to restore the original root and member manifests and
lock. The replay uses the judged files and keeps the installed
`node_modules`. The wrapper names any path it leaves alone because
the path changed identity or type, or its bytes differ from the
post-preview snapshot. It does not write through replacement symlinks.

With the [install proxy](#the-install-proxy) on, the wrapped commands in the last column can be checked when they request a recognized file from a listed registry through it.

::: warning Gap
Yarn has no hook. A tool started by its full path or through another launcher (`python -m pip`, `corepack`) does not start the wrapper or the proxy. Keep the [CI gate](ci.md) on the lockfile as a separate check.
:::

### Package runners

The wrapper checks the package selection before starting the executable,
even on a cache hit and with the install proxy off. Call the explicit
wrapper or use its PATH shim:

```sh
fastvuln npx --yes cowsay hello
fastvuln npm exec --yes --package=cowsay -- cowsay hello
fastvuln npm create --yes vite@latest
fastvuln uvx pycowsay hello
fastvuln uv run --no-project --with pycowsay pycowsay hello
```

With npm's `--package` (or npx's `-p`), those specs are dependencies and
the first positional argument is the binary. Otherwise the first
positional argument is the package spec. Use `--` with npm exec to keep
options for the binary separate from options for npm.

In a terminal, a runner that has to install something first needs
`--yes` (or npm's `yes` setting); without it the wrapper refuses rather
than let npm prompt. Outside a terminal (CI, cron) npm's own default
applies.

npm previews in a temporary prefix with lifecycle scripts disabled. For
a new install the wrapper materializes the checked lock, then runs
installation scripts and the verified binary after the verdict. Where
the project or npx cache provides a verifiable installation, it checks
that installed selection. It will not look up another binary on PATH
if it cannot verify the owner. Shell strings (`--call` or `-c`),
ambiguous workspaces and unverified global binaries are refused.
An installed npm package is also refused if a module directory inside
one of its subdirectories could bypass the checked dependency tree.

uv uses prebuilt wheels for the selected installed Python and does not
download a new interpreter. It verifies the launcher against its owning
distribution's installed record. It can reuse a verified installed
tool. It resolves again instead of guessing which ephemeral environment
belongs to the request, but uv can still reuse cached metadata and wheels.

A project `uv run --with` requires a current registry-backed project
lock it can verify. With `--no-sync` the wrapper checks the already-installed
project packages as well as the overlay. A launcher from the checked base
project runs with the overlay interpreter so it can import both sets.
Harmless uv configuration, such as download concurrency, does not block
the wrapper. It refuses settings that can change the closure unless it
can carry them into the checked resolution.
Like uv, `uvx` and `uv tool run` ignore project-local configuration,
including `[tool.uv.sources]`. User and system settings still apply to
the preview's input validation. [uv configuration discovery](https://docs.astral.sh/uv/concepts/configuration-files/)

Registry-only previews restrict package manager requests to configured
registry origins. The wrapper refuses explicit Git, URL and local
package inputs by default. It also refuses previews and executable
owners it cannot verify. For a trusted command the wrapper cannot
check, use `FASTVULN_HOOK=0` for that invocation. An enabled install proxy still
checks recognized downloads. Neither check is a sandbox.

#### Measured runner overhead

Linux x86-64, Ryzen 9 9950X, Node 26.14.0, npm 11.21.3, uv 0.13.12
and Bun 1.4.5.
The loopback benchmark used 30 balanced pairs per row, a fresh local
database, and sync and install proxy off. Warm caches were seeded
outside the timed commands. Added time is the median of the paired
differences, not the difference of the two medians.

| Runner | Cache | Hook off | Checked | Added |
| --- | --- | ---: | ---: | ---: |
| npx | Cold | 175.3 ms | 405.2 ms | 229.5 ms |
| npx | Warm | 146.0 ms | 175.9 ms | 30.7 ms |
| uvx | Cold | 87.1 ms | 101.4 ms | 14.5 ms |
| uvx | Warm | 20.6 ms | 59.6 ms | 38.8 ms |

Each traffic cell is total requests / artifact responses across 30
timed samples. Preview and staging are the checked phases. With the
hook off, the native runner owns the entire invocation. The fixture
executables made no requests.

| Runner | Cache | Preview | Staging | Checked total | Hook-off total |
| --- | --- | ---: | ---: | ---: | ---: |
| npx | Cold | 30 / 0 | 30 / 30 | 60 / 30 | 90 / 30 |
| npx | Warm | 30 / 0 | 0 / 0 | 30 / 0 | 30 / 0 |
| uvx | Cold | 90 / 60 | 30 / 30 | 120 / 90 | 120 / 90 |
| uvx | Warm | 30 / 0 | 30 / 30 | 60 / 30 | 30 / 0 |

### Python source builds

With source builds enabled, resolution can run package code. The proxy refuses a blocked source distribution request it recognizes before forwarding it, but a cached or unobserved archive can still run build code.

Checked installs look for prebuilt packages called wheels. fastvuln tells
pip to use wheels only and tells uv not to build from source. It applies
the same restriction to the real install. If a checked resolution needs
a source build, fastvuln exits with code `2` instead of retrying. A build
can run package code before fastvuln has an answer.

The uv wrapper also passes `--no-build` to commands that can resolve
without a vulnerability check, such as `uv lock`, `uv add --no-sync`,
`uv remove`, `uv tree`, and `uv export`. uv reports failures for these
commands with its own exit code.

The wrappers also refuse direct requirements in arguments and local
requirements files, including Git references, URLs, and paths. Pass index
packages by name and version. Use local UTF-8 requirements files, with one
option per line. Attached pip options follow pip's syntax: `-r=FILE`
means a file named `=FILE`. Use `-r FILE` or `--requirement=FILE` for
a file named `FILE`.

After checking pip's preview, fastvuln downloads only the selected
archives into a private directory. It uses your hash pins when present,
even if an index advertises a different hash, and computes SHA-256 from
the staged bytes. The download uses index, link, and trust settings from
your requirements files and pip's install configuration. If you use a
custom CA, set `cert` in pip's configuration or pass `--cert FILE` on the
command line. pip does not support that option in requirements files.
The final install uses the staged files and checked versions without
resolving their dependencies again. For a trusted source archive with
`#subdirectory=PATH`, it keeps the selected subproject.

`uv sync`, project `uv run`, and syncing `uv remove` check the dependencies selected for the
current platform, extras, and groups, including packages already
installed at the same version. A source-only dependency in an unselected
extra does not block those installs. `uv run --isolated` checks the
entire lock because a project sync cannot preview its temporary
environment. Plain local scripts can run in the checked project
environment. Creating or updating a lockfile still resolves the whole
project and may require source metadata. The wrapper applies a removal
without syncing first, then checks the resulting environment. It restores
the manifest and lockfile if the check refuses the sync or the final
sync fails, including when the proxy blocks a download during that sync.
If another process has changed either file since the removal, the
wrapper reports that path and leaves it as it is.

For code you trust, opt in for one command:

```sh
FASTVULN_ALLOW_SOURCE_BUILD=1 fastvuln pip install trusted-package
```

The opt-in works with shims too. It permits source builds and prints a
warning on stderr. It also permits trusted local pip editables such as
`pip install -e .`. fastvuln checks the registry dependencies pip plans
to install and stages their archives. Trusted builds may fetch their own
build requirements, which are outside this install check.

::: warning Scope
This is a build restriction, not a sandbox. pip's wheel-only flag filters
index candidates. When dependency metadata contains a direct reference
to a source package, pip can still run that package's build code before
fastvuln has a verdict, even without the opt-in. Use trusted Python
indexes and keep the lockfile gate. uv's build restriction does not
prevent building the project explicitly requested by `uv build`.
:::

### Python wrapper refusals

| Refusal | How to proceed |
|---|---|
| pip would read implicit requirements or constraints from `PIP_REQUIREMENT`, `PIP_CONSTRAINT`, or pip config | Unset the variable or remove the config setting. Run `fastvuln pip install -r FILE` or `fastvuln pip install -c FILE PACKAGE`. |
| pip or the uv wrapper cannot interpret grouped short flags or an unknown option | Use full option names and separate short flags. For example, use `fastvuln pip install -q -r FILE`. |
| pip's report has no SHA-256 hash and you did not pin the archive | Use an index that supplies hashes or provide your own hash pin. |
| A staged pip archive does not satisfy all hash pins for its package | Use a requirements file for the selected platform and version if different marker branches use different pins. |
| pip requests a VCS checkout or a non-editable directory | Use a trusted hashed archive. For a trusted local directory, opt in to source builds and use `fastvuln pip install -e PATH`. |
| `uv run` with inline script metadata, a remote or stdin script, a projectless run without `--with`, or `uv sync --script` | These environments are not checked. Only for a command you trust, set `FASTVULN_HOOK=0` for that invocation. |
| `uv run --with-editable` or `--with-requirements`, including with `--no-sync` | Put supported registry requirements in `uv run --with PACKAGE` or use `fastvuln uv add PACKAGE`. For trusted inputs the wrapper cannot check, set `FASTVULN_HOOK=0` for the invocation. |
| `uv run` needs to sync but `uv.lock` is missing or out of date | Run `fastvuln uv sync` or `uv lock`, then retry. The wrapper does not silently use a stale lock. |
| `uv sync --locked` or `--frozen` without an existing lock | Create it with `uv lock`, or run `fastvuln uv sync` without those flags. For `--dry-run` or `--check`, create the lock first and include `--locked`. |
| Upgrade flags on `uv sync` or `uv run` | Run `uv lock --upgrade`, `uv lock --upgrade-package PACKAGE`, or `uv lock --upgrade-group GROUP`. Then run `fastvuln uv sync --locked` or retry `uv run` without the upgrade flag. |
| uv is too old or does not emit the expected JSON preview plan | For checked `uv sync`, project `uv run`, syncing `uv remove`, `uv pip install`, and `uv pip sync`, use uv **0.13.12** or newer with the JSON preview format. |
| uv pip's preview does not identify a package's origin | For a trusted source only, set `FASTVULN_ALLOW_SOURCE_BUILD=1` and retry. |

If a trusted command must use a workflow the wrapper cannot check, set
`FASTVULN_HOOK=0` for that command. `FASTVULN_ALLOW_SOURCE_BUILD=1` permits
source inputs and builds, but does not bypass the plan and lock checks.

## The install proxy

The wrappers above read what a command says it will install. The install proxy looks at what the command downloads. It is off unless you turn it on, and it is one more check on top of the wrappers, not a replacement for them or for the [CI gate](ci.md). Read [what it does not see](#what-the-proxy-does-not-see) before you count on it.

```sh
export FASTVULN_PROXY=1
fastvuln npx --yes cowsay hello
fastvuln uvx pycowsay hello
fastvuln npm install express
```

With `FASTVULN_PROXY=1` a wrapper starts an HTTPS proxy on a loopback port and stops it when the command exits. The proxy checks the name and version in recognized URL paths it receives for listed registries. It refuses a blocked or unknown download request with `403` before forwarding it. The wrapper prints the reason and exits non-zero, using exit `2` when the proxy could not get an answer. No certificate is installed in a trust store.

What it adds to the pre-install check:

- `pip download` gets this download check even though it has no pre-install check. The proxy also checks downloads made by covered package runners, in addition to their pre-check.
- The proxy can see a request the resolution did not report, such as one a lifecycle script sends through the proxy to a listed registry.
- Python previews, uv locking, pip archive staging, and the real install all use the same proxy. The wrapper keeps its wheel-only default and its checked install plan. A recognized download refused during preview or staging stops the install, and fastvuln reports the proxy's reason once.
- If you opt into source builds, the proxy can block a recognized source distribution request during resolution before forwarding it. It cannot block build code from a cached or unobserved archive.

When the wrapper has a pre-install check, it still runs before the install. `FASTVULN_HOOK=0` skips the wrapper's Python restrictions and pre-check without turning off an enabled proxy. For example, it lets the proxy check downloads from `uv run --with` without pre-checking the command.

### How it works

- **Which hosts.** `registry.npmjs.org`, `registry.yarnpkg.com`, `pypi.org` and `files.pythonhosted.org`. Add registries with `FASTVULN_PROXY_HOSTS=npm=mirror.example,pypi=files.example:8443`. Each comma-separated entry declares an ecosystem and accepts an optional port. Every other host is tunnelled untouched: the proxy cannot read it, and the tool verifies its certificate itself.
- **Which requests.** On those hosts, a request for a package file: an npm tarball, a wheel or a source distribution, read from the file name in the URL. Every other request (package metadata, index pages, the registry's API) is forwarded. A package file whose name or version cannot be read is refused.
- **Certificates.** The proxy answers for a registry with a certificate from an authority made for that one command. The authority has a root, whose key signs one intermediate and is dropped at once, and that intermediate, whose key stays in memory. The intermediate carries X.509 name constraints for the hosts above, so a tool that trusts the root accepts it for those hosts and for no other. Only public certificates are written, to a directory of your user that is removed when the command exits. npm 11, Node 26, pip 26.2 and uv 0.13 were each run against a certificate from this authority for another host, and each refused it; `mise run e2e` repeats that.
- **Who can use it.** Only the command it was started for. The proxy URL in the command's environment holds a random secret, and a request without it gets a `407`.
- **Your proxy settings.** A proxy you already use (`HTTPS_PROXY`, `proxy` in `.npmrc` or in `pip.conf`) stays the way out. If npm hides a protected proxy setting, fastvuln stops without printing the value or connecting directly. `NO_PROXY` follows the wrapped tool's rules.
- **Pip upstreams.** The proxy uses `PIP_PROXY`, then the wrapped command's section (such as `[install]` or `[download]`), then `[global]`. A checked install uses its install settings for staging too. Pip ignores `NO_PROXY` when an explicit upstream is configured in `PIP_PROXY` or `pip.conf`. The wrapper refuses pip's `--proxy` flag whenever the install proxy is enabled, even if the pre-check is off. Use `PIP_PROXY` or `pip.conf` instead.
- **Your TLS trust.** The proxy respects explicit CA bundles. For npm, npx, pnpm, Yarn, Bun and Poetry, it reads the selected runtime's default roots when no bundle is configured. It refuses to start if it cannot identify those roots. For Node and Bun, `NODE_EXTRA_CA_CERTS` adds roots instead of replacing them. The [reference](reference.md#behind-the-install-proxy) lists the variables changed for the child.
- **Idle connections.** Uploads, response bodies, tunnels and upgraded connections close after 30 seconds without progress. An idle tunnel alone does not make the install fail.
- **Startup.** npm, npx and pip need a local configuration query before the proxy starts. If the npm launcher hides its Node executable, the wrapper also queries npm for the runtime path. These queries do not contact a registry.

The proxy also runs `fastvuln pnpm`, `fastvuln yarn`, `fastvuln bun` and `fastvuln poetry`, or their PATH shims. With the proxy off, these commands run unchanged. The pnpm and Poetry hooks and the Bun scanner remain separate. Installing their shims does not install their hooks or scanner.

Loopback tests cover pnpm 10, Yarn 4, Bun 1.4 and Poetry 2.5. Yarn Classic is not supported. pnpm reads its effective settings offline without running pnpmfiles, installing config dependencies or bootstrapping a pinned version. A standalone pnpm with an unidentified embedded Node needs an explicit `cafile`. Yarn's Git subprocess keeps the user's general proxy variables. Bun uses its own roots and any explicitly requested system roots. When Bun would load dotenv files, run `bun --no-env-file` with the flag before the subcommand to use only the process environment. Poetry uses Requests' configured bundle or its certifi default. The wrapper refuses Bun's install CA override, Yarn's per-host network settings and Poetry's per-repository TLS overrides. The shims are not available on Windows.

With the proxy on, Yarn needs the standalone Yarn 4 executable from
`@yarnpkg/cli-dist` on a trusted PATH. The wrapper refuses Corepack,
project-local launchers, and Yarn configuration with `yarnPath` or
plugins. A nested Yarn command can reuse an outer proxy only if its
effective configuration routes both HTTP and HTTPS through that proxy
without per-host overrides.

### What the proxy does not see

A clean install behind the proxy means that no download it could judge was refused. It does not mean that everything the command fetched was judged.

::: warning Gap
A warm cache. A version that is already in the tool's cache is not
downloaded, so the proxy never sees it. Covered commands, including
`npx` and `uvx`, still check the selected version unless the pre-check
is explicitly disabled.
:::

::: warning Gap
Registries that are not on the list. Only the four public hosts and the ones in `FASTVULN_PROXY_HOSTS` are judged. A private registry, a mirror, the same registry reached by its IP address, a Git dependency and a tarball URL on another site all pass as tunnels. The registries named in `.npmrc`, `pip.conf` or `pyproject.toml` are not discovered yet: list them yourself.
:::

::: warning Gap
`NO_PROXY`, and programs that do not use the proxy. The wrapper removes entries that overlap an intercepted host and port. An exception limited to a different port can stay. A script that sets the exceptions again or unsets `HTTPS_PROXY` goes around the proxy. So does a tool that accepts its own `--proxy` or `--noproxy` override, or a program that never reads the proxy variables. Wrapped pip rejects its own `--proxy` override.
:::

::: warning Gap
Tools started without the wrapper. The proxy starts only inside a fastvuln wrapper or shim. `python -m pip`, a direct `corepack` invocation and a tool run by its full path do not start it.
:::

::: warning Gap
`fetch` in Node scripts. `fetch` in Node reads the proxy variables only when `NODE_USE_ENV_PROXY` is set. The wrapper sets it, and Node 26 honours it (checked). A Node too old to know the variable ignores it, and a script that downloads with `fetch` then goes straight to the registry.
:::

Three more limits follow from how the proxy decides:

- **Paths that are not package file names.** A registry that serves package files under a path that does not end in the file's name is not judged: the proxy forwards such a path as metadata.
- **The name, not the bytes.** The decision is on the name and version in the URL. The proxy does not open the file.
- **Redirects.** A judged package request can redirect only to a recognized package path on a listed host. The proxy forwards redirects from unjudged requests and reports an unlisted destination as `fastvuln: not checked: … redirects to …`.

### Measured coverage

These results come from loopback installs on Linux using a synthetic blocked version.
The tests run the proxy alone and the pre-check or hook alone, so both
columns can say yes. “Input refused” means the default wrapper
stops the command before it checks a package version. The proxy-only run
does not use that input restriction. The redirect stays on the declared host. The IP
case reaches the same registry at an address not on the host list. The
`NO_PROXY` case starts with the declared registry in the bypass list.
Yarn's HTTP client does not use that list. Git uses a local repository. These results do not cover arbitrary scripts
or registry configurations.

<!-- proxy-coverage:start -->

| Manager | Case | Checked by proxy | Checked by pre-check or hook | Not checked |
| --- | --- | --- | --- | --- |
| npm | Warm cache | — | Yes | — |
| npm | Redirect | Yes | Yes | — |
| npm | Private registry declared | Yes | Yes | — |
| npm | Private registry not declared | — | Yes | — |
| npm | Direct tarball / wheel URL | Yes | Yes | — |
| npm | Registry by IP | — | Yes | — |
| npm | Git dependency | — | Yes | — |
| npm | Lockfile install | Yes | Yes | — |
| npm | NO_PROXY bypass | Yes | Yes | — |
| npx | Warm cache | — | Yes | — |
| npx | Redirect | Yes | Yes | — |
| npx | Private registry declared | Yes | Yes | — |
| npx | Private registry not declared | — | Yes | — |
| npx | Direct tarball / wheel URL | Yes | Input refused | — |
| npx | Registry by IP | — | Yes | — |
| npx | Git dependency | — | Input refused | Yes |
| npx | Lockfile install | — | — | No lockfile install command |
| npx | NO_PROXY bypass | Yes | Yes | — |
| pip | Warm cache | — | Yes | — |
| pip | Redirect | Yes | Yes | — |
| pip | Private registry declared | Yes | Yes | — |
| pip | Private registry not declared | — | Yes | — |
| pip | Direct tarball / wheel URL | Yes | Input refused | — |
| pip | Registry by IP | — | Yes | — |
| pip | Git dependency | — | Input refused | Yes |
| pip | Lockfile install | Yes | Yes | — |
| pip | NO_PROXY bypass | Yes | Yes | — |
| uv | Warm cache | — | Yes | — |
| uv | Redirect | Yes | Yes | — |
| uv | Private registry declared | Yes | Yes | — |
| uv | Private registry not declared | — | Yes | — |
| uv | Direct tarball / wheel URL | Yes | Input refused | — |
| uv | Registry by IP | — | Yes | — |
| uv | Git dependency | — | Input refused | Yes |
| uv | Lockfile install | Yes | Yes | — |
| uv | NO_PROXY bypass | Yes | Yes | — |
| uvx | Warm cache | — | Yes | — |
| uvx | Redirect | Yes | Yes | — |
| uvx | Private registry declared | Yes | Yes | — |
| uvx | Private registry not declared | — | Yes | — |
| uvx | Direct tarball / wheel URL | Yes | Input refused | — |
| uvx | Registry by IP | — | Yes | — |
| uvx | Git dependency | — | Input refused | Yes |
| uvx | Lockfile install | — | — | No lockfile install command |
| uvx | NO_PROXY bypass | Yes | Yes | — |
| pnpm | Warm cache | — | Yes | — |
| pnpm | Redirect | Yes | Yes | — |
| pnpm | Private registry declared | Yes | Yes | — |
| pnpm | Private registry not declared | — | Yes | — |
| pnpm | Direct tarball / wheel URL | Yes | — | — |
| pnpm | Registry by IP | — | Yes | — |
| pnpm | Git dependency | — | — | Yes |
| pnpm | Lockfile install | Yes | Yes | — |
| pnpm | NO_PROXY bypass | Yes | Yes | — |
| yarn | Warm cache | — | — | Yes |
| yarn | Redirect | Yes | — | — |
| yarn | Private registry declared | Yes | — | — |
| yarn | Private registry not declared | — | — | Yes |
| yarn | Direct tarball / wheel URL | Yes | — | — |
| yarn | Registry by IP | — | — | Yes |
| yarn | Git dependency | — | — | Yes |
| yarn | Lockfile install | Yes | — | — |
| yarn | NO_PROXY bypass | — | — | Not applicable (Yarn ignores NO_PROXY) |
| bun | Warm cache | — | Yes | — |
| bun | Redirect | Yes | Yes | — |
| bun | Private registry declared | Yes | Yes | — |
| bun | Private registry not declared | — | Yes | — |
| bun | Direct tarball / wheel URL | Yes | — | — |
| bun | Registry by IP | — | Yes | — |
| bun | Git dependency | — | — | Yes |
| bun | Lockfile install | Yes | Yes | — |
| bun | NO_PROXY bypass | Yes | Yes | — |
| poetry | Warm cache | — | Yes | — |
| poetry | Redirect | Yes | Yes | — |
| poetry | Private registry declared | Yes | Yes | — |
| poetry | Private registry not declared | — | Yes | — |
| poetry | Direct tarball / wheel URL | Yes | — | — |
| poetry | Registry by IP | — | Yes | — |
| poetry | Git dependency | — | — | Yes |
| poetry | Lockfile install | Yes | Yes | — |
| poetry | NO_PROXY bypass | Yes | Yes | — |

<!-- proxy-coverage:end -->

## Poetry

```sh
fastvuln hook install poetry
```

This adds a plugin to Poetry (`poetry self add`). It checks eligible
registry dependency operations passed to Poetry's executor by commands
such as `install`, `add`, `update` and `sync`. A refusal stops that
batch before the executor installs it. The check does not cover plugin
activation, solver metadata work or the root build. If no eligible
operations exist, Poetry can build and install the current project
without a dependency verdict. `poetry install --no-root` skips that root
step. Remove the plugin with `fastvuln hook uninstall poetry`.

## Composer

```sh
fastvuln hook install composer
```

This installs a plugin in Composer's global directory
(`composer global require`) and allows that one plugin in the global
`allow-plugins`. It needs Composer 2.2 and PHP 7.4 or later, and it is tested
with Composer 2.2 and 2.11. The plugin checks every package version that
`install`, `update`, `require`, `remove` or `create-project` is about to
install, before Composer downloads it. After a refusal it puts
`composer.json` and `composer.lock` back as the command found them.

What it does not cover:

- `--no-plugins` turns it off. Composer can also disable plugins when it runs
  as root without `COMPOSER_ALLOW_SUPERUSER=1`.
- Plugins the project already has installed, and `pre-install-cmd` and
  `pre-update-cmd` scripts, run before the check.
- `composer create-project` downloads the root package before the check. Its
  dependencies are checked.
- `composer update --no-install` writes a lock without a check. The next
  `composer install` checks it.
- `composer reinstall` and packages already in `vendor` are not checked
  again. Packages from `path` repositories are skipped.
- A branch such as `dev-main` often has no answer. That prints a warning, and
  `FASTVULN_STRICT=1` refuses it.

Composer has its own [dependency policies](https://getcomposer.org/doc/06-config.md#policy).
They can run next to fastvuln. Remove the plugin with
`fastvuln hook uninstall composer`.

## Settings

The hooks, the wrappers and the Bun scanner read the same variables.

| Variable | Default | Meaning |
|---|---|---|
| `FASTVULN_FATAL_SEVERITY` | `high` | `critical`, `high`, `medium`, `low` or `none`: unsuppressed vulnerabilities at or above it refuse the install |
| `FASTVULN_ALLOW_STALE` | off | `1` is the break-glass for a stale database: a warning instead of a refusal |
| `FASTVULN_MAX_AGE` | `2h` | how old the publisher's `verified_at` may be |
| `FASTVULN_STRICT` | off | `1` makes the wrappers, the Bun scanner and the Composer plugin refuse unknown verdicts |
| `FASTVULN_SYNC` | on | `0` skips the sync in front of the check |
| `FASTVULN_SYNC_TIMEOUT` | `20s` | give up a slow sync and answer from the installed database |
| `FASTVULN_HOOK` | on | `0` skips the hook or wrapper pre-check, not an enabled install proxy |
| `FASTVULN_PROXY` | off | `1` runs supported package managers behind the [install proxy](#the-install-proxy) |
| `FASTVULN_PROXY_HOSTS` | | extra `npm=host[:port]` or `pypi=host[:port]` entries, comma-separated |
| `FASTVULN_BIN` | the binary that installed the hook | the `fastvuln` the hook runs |
| `FASTVULN_CACHE_DIR`, `FASTVULN_OCI_REPO` | | where the database lives, and the stream it syncs from |

See the [generated observations](protection-contract.md#e2e-command-observations)
for exact invocations, fixture conditions and unproven cases.
