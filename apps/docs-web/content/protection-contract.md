---
title: Protection contract
description: What fastvuln checks before package code runs, and where the check stops.
group: Reference
order: 2
icon: shield-check
---

# Protection contract

fastvuln checks reported malware and known vulnerabilities for the package
versions it can look up. No finding means no active advisory matched the
versions checked. It does not mean the package is safe. fastvuln does not
sandbox code, inspect what it does, or detect unreported malware.

## Where each layer stops

| Layer | What it checks | What it does not promise |
| --- | --- | --- |
| Bun security scanner | Checks exact npm registry versions Bun passes to the configured scanner. In the refusal probes, the package was not linked into the project's `node_modules`. | Bun may already have downloaded and extracted the dependency into its cache. The scanner does not protect its own bootstrap or cover all Git, URL and local inputs. |
| pnpm global pnpmfile | Checks eligible npm versions in the wanted lockfile at `preResolution`, including frozen installs, and eligible registry manifests at `readPackage`. In the refusal probes, the package was not linked into the project's `node_modules`. | Not a guarantee against earlier fetches or work elsewhere in the command. Non-registry entries can pass unchecked. Project pnpmfiles and configuration dependencies run outside this check. `--ignore-pnpmfile` and disabling the hook bypass this layer. |
| Poetry plugin | Checks registry-backed, non-skipped install or update operations before the installer executor starts the batch. A refusal prevents that batch from installing packages or invoking their install-phase build backend or `setup.py`. | Resolution can download packages or run code for metadata before the executor check. Plugins load earlier. The root project can build and install without a dependency verdict. Git, URL, file, directory and already-satisfied operations can be skipped. The plugin does not separately check build-system requirements. |
| Composer plugin | Checks the package versions of Composer's install and update operations at `pre-operations-exec`, before Composer downloads them. In the refusal tests nothing was added to `vendor`, and `composer.json` and `composer.lock` were as before. | Project plugins that are already installed, and `pre-install-cmd` and `pre-update-cmd` scripts, run earlier. `create-project` fetches its root package first. `path` packages are skipped. `--no-plugins` and disabling the hook bypass this layer. |
| npm CLI wrapper | Checks registry versions from the selected frozen lockfile or a lockfile-only npm preview with lifecycle scripts disabled. Checked, non-frozen local installs replay the judged lock with `npm ci` or `npm install-ci-test`. A refusal prevents the replay and its lifecycle and test scripts. | The check does not inspect scripts or artifact bytes. The global scratch preview does not bind the final global tree. The registry can change between preview and install. |
| Package runner wrappers | Check the selected registry dependency closure before launching `npx`, `npm exec`, `npm init` or `npm create` with an initializer, `uvx`, `uv tool run`, or supported `uv run --with` invocations. They check without the proxy, even for verifiable cached or installed selections. | Bare `npm init` has no initializer to check. An unverified executable or dependency closure can be refused. Python source opt-in can run build code before the decision. These checks do not sandbox a command. |
| pip and uv CLI wrappers | Check registry versions from the checked plan or lockfile before the real install. By default, pip filters index candidates to wheels and uv is told not to build from source during preview and install. pip stages the selected archives, checks their hashes and installs without resolving dependencies again. | This is not a sandbox. A source reference inside pip dependency metadata can run build code during resolution even without the source opt-in. With the opt-in, builds can run before the verdict and build requirements are not all checked. uv's build restriction on some resolve-only commands does not add an advisory check. It does not prevent `uv build` from building the requested project. |
| PATH shims | When a shim is the executable selected, it routes to the same wrapper. It does not make a second decision or install a native hook. | A full path, different launcher such as `python -m pip` or Corepack, or altered PATH can bypass the shim. An independently configured native integration can still run. |
| Opt-in install proxy | Judges a recognized artifact request for a listed registry that actually reaches the proxy. It refuses blocked or unanswerable requests before forwarding them or delivering the artifact. Covers preview and final download where the tool uses the proxy. | A cache hit does not make a request. Unlisted registries, unmatched paths, unwrapped launches, and tools or scripts that bypass the proxy are outside coverage. A judged request may only redirect to a listed recognized artifact path. An unjudged request can redirect out of coverage. The proxy checks the name and version in the URL, not the bytes. It does not show that no code has run. |
| GitHub Action gate | Verifies a restored OSV snapshot if present, revalidates against the origin, then scans the selected lockfile inputs. It refuses any unsuppressed finding. By default it also refuses unknowns and skipped entries. If the job honors the failure, the later install step does not start. | It is not an install monitor. A late scan cannot stop code that already ran. A passing gate covers only what was scanned. It does not enforce which lockfile a later tool opens. Setup-only has no scan verdict. Optional Action shims have the wrapper's support and install threshold. They do not configure native integrations. |

The protection boundary is different for each command. “Before this artifact
was downloaded,” “before the dependency batch ran,” and “before the install
step started” are different claims.

### Command-specific limits

- With an explicit wrapper or the matching shim, npm checks its
  [allowlisted install commands](install-hooks.md#what-a-wrapper-checks-and-what-it-lets-through).
  An option fastvuln does not recognize before the npm subcommand
  returns exit 2 before npm starts. For example, put `--depth` after
  `install`. Leading `-g` and `--location global` are recognized.
  The wrapper resolves npm 11 aliases and unique abbreviations
  before checking the command. An ambiguous or unrecognized
  spelling returns exit 2 instead of reaching npm unchecked.
  With the pre-check enabled, fastvuln exits 2 if it cannot plan the
  install. A checked local install requires a `package.json` at npm's
  effective root. A child with `node_modules` can be that root even
  when only its parent has a manifest. A checked global install
  requires an explicit package that the preview can check, so bare
  `npm install -g` is refused. An effective `location=global` works
  like `-g`, whether set in npm configuration or passed before or
  after the subcommand.
  The wrapper reads npm's configuration locally and refuses explicit prefix
  routing, including `--prefix`, `-C`, their aliases and a prefix set
  through the environment. Remove the override and run from the target
  project directory. In the tested npm version, a project or user
  `.npmrc` prefix does not redirect a local install.
  The wrapper asks npm which project a checked local install would use.
  If npm selects a workspace root above the current member, fastvuln
  exits 2. Run from that root and select the member with `--workspace`.
  A preview must write a fresh lockfile. Fastvuln exits 2 before
  starting the install if a flag or npm configuration disables the
  lockfile. A matching root does not skip the preview. Frozen
  replay replaces the contents of `node_modules` and can run root
  lifecycle scripts. In a 30-pair loopback test with one dependency
  and a warm cache, the median added time was 126 ms. A checked,
  non-frozen `--package-lock-only` request stops after the check.
  The local `--no-save` replay uses the judged manifest and lock,
  then restores the originals after npm exits. It keeps installed
  modules. On refusal the wrapper attempts to restore the root and workspace
  manifests and the lock. It names any path it leaves alone because
  its identity or type changed or its contents differ from the
  post-preview snapshot.
- The npm wrapper can drop non-error lockfile skips before strict judging.
  pnpm and Poetry can silently skip local or other non-registry entries,
  even when `FASTVULN_STRICT=1` is set. A successful install containing
  those entries is not evidence that they were checked. pnpm and Poetry
  can also silently allow an unknown verdict other than missing required
  OSV coverage.
- The [runner wrappers](install-hooks.md#package-runners)
  refuse a selection they cannot verify. npm previews new installs
  with lifecycle scripts disabled and runs the checked executable only
  after the verdict. For uv runners the default preview uses wheels
  with an installed interpreter. They do not download an interpreter.
  Registry origins and executable ownership are checked by the runner
  wrapper separately from the download proxy.
- Yarn has no fastvuln install hook. The Action can scan a supported
  Yarn lockfile before the install.
- The proxy entry points are the npm, npx, pip, uv, uvx, pnpm, Yarn 4,
  Bun and Poetry wrappers and their shims. For pnpm, Yarn, Bun and
  Poetry, the wrapper hands off when the proxy is off. The pnpm,
  Poetry and Composer hooks and Bun scanner remain separate. `FASTVULN_HOOK=0`
  skips a wrapper's pre-check and Python build restriction, and the
  pnpm, Poetry and Composer hooks honor it too. It does not turn off an enabled
  proxy or the standalone Bun scanner. With the pre-check disabled,
  the `uvx` pass-through does not add `--no-build`.
  `uv add --frozen` is not advisory-checked
  as a syncing add, even when it still receives the source restriction.
- In CI, pin and scan the **complete dependency closure** and enforce
  the scanned selection during install. For example, a requirements file
  that pins only direct dependencies can pass the Action gate while pip
  installs an unlisted and unscanned transitive dependency. A pin is not
  a guarantee of closure. An npm gate scanning only `package-lock.json`
  must also reject `npm-shrinkwrap.json`, which can take precedence and
  leave the selected scan with zero entries. For a Bun gate that scans
  only `bun.lock`, reject the legacy `bun.lockb` path too. Keep the
  [file and symlink guards](ci.md#github-actions) in those jobs.

### Not covered by install integrations

- PATH shims and the proxy are not supported on Windows. The GitHub
  Action is supported on Linux and macOS, not Windows.
- Go and other scan-only ecosystems have no install integration. In
  particular, fastvuln does not wrap `go get`, `go install` or `pipx install`.
- Do not infer checks for `pnpm dlx`, `yarn dlx`, `bun update` or `bun ci`
  from tests of other subcommands. The table marks those forms unproven.
- An advisory with only a CVSS v4 vector and no recognized severity
  label has unknown severity. It warns under local install thresholds
  even at `low`. That is an advisory finding, not an unknown verdict.
  The Action scan still refuses the unsuppressed finding.

## When a check cannot answer

| Condition | Local install integrations | GitHub Action scan |
| --- | --- | --- |
| OSV missing, unreadable or missing the queried supported ecosystem | A check requiring OSV cannot allow that result. Where no check ran, there is no corresponding guard. | No clean verdict. Database preparation can fail before the scan starts. |
| OSV stale after any due refresh | Refusal unless `FASTVULN_ALLOW_STALE=1`. With that override, warn and still apply findings. It does not cover missing OSV data or a missing shard. | Refusal. The local stale override does not relax the gate. |
| Unknown or skipped input | Without the proxy, wrappers, Bun and Composer warn on unknown verdicts by default. `FASTVULN_STRICT=1` refuses the unknowns they surface. pnpm and Poetry do not implement that strict setting. Some skips never become unknown verdicts. The proxy refuses unknowns for recognized requests, and the same stricter judge applies to a wrapper pre-check in its proxy session. | Strict by default. Unknowns and skipped entries refuse the scan. Action shims also default to strict on wrapper verdicts. |
| Offline or OSV origin down | A fresh local snapshot can answer. A missing or stale snapshot follows the rules above. The package manager may still need the network. A warm cache can mean no proxy check at all. | Verification and origin revalidation must succeed. Cached OSV alone does not give a verdict. |
| Optional Aikido feed missing, stale or down | Warn. A verified last-good snapshot can still report malware. A corrupt or mismatched snapshot contributes nothing. It cannot fill an OSV coverage gap. `FASTVULN_SOURCES=osv` disables its fetch and lookups. | Same source distinction. The Action caches only the OSV slot. |
| Checker missing, error or timeout | A check that cannot return a decision is not a pass. This does not change a pass-through command into a checked command. | No clean verdict. Treat any nonzero result as a failed gate. |

Local install integrations refuse unsuppressed malware and vulnerabilities
at or above the install threshold. Below-threshold or unscored vulnerabilities
warn. Interactive Bun can ask about warnings. The Action **scan** does not
use the install severity threshold. Standalone `check` and `scan` return
`1` for an active finding, `2` for no answer when there is no finding, and
`0` otherwise. Wrapper and manager exit codes are not interchangeable with
those scan codes. The action can fail in setup without producing a scan
result at all.

An [exception](install-hooks.md#exceptions) removes only its matching
advisory, not missing OSV coverage or an unknown verdict. Malware needs an
exact advisory ID, ecosystem, package and version. The Action scan and its
shims use no exceptions by default. `exceptions: base` selects eligible
trusted base-branch policy, not the checked-out or machine policy.
Standalone Bun policy is separate.

## Defaults and changes

| Setting | Default | Decision |
| --- | --- | --- |
| `FASTVULN_PROXY` | `off` | ADR-0022 |
| `FASTVULN_FATAL_SEVERITY` | `high` | ADR-0022 |
| `FASTVULN_STRICT` (local wrappers and Bun) | `off` | ADR-0022 |
| Aikido source | `on` | ADR-0022 |
| `FASTVULN_ALLOW_SOURCE_BUILD` | `off` | ADR-0022 |
| `FASTVULN_ALLOW_STALE` | `off` | ADR-0022 |
| Action `strict` | `on` | ADR-0022 |

A default changes only with a reviewed ADR amendment. Register scope,
project mix, minimum sample sizes, pass budgets and rollback criteria
before gathering results. Compare the old and proposed defaults using
the same supported tools and fixtures. Require the matrix diff, the logs
showing when code or transfers occurred, repeated compatibility and
latency measurements, and an opt-out and rollback plan. An install that used to be refused
must not become allowed or warning-only without an explicit approved
scope decision backed by that evidence. If evidence is missing or does
not meet the registered criteria, keep the old default.

## E2E command observations

This table is generated from real package-manager commands against loopback
fixtures. Observations are from the source checkout under test, **not** a
qualification of a released CLI, scanner and Action combination. A row
applies only to its stated entry and scenario. “Unproven” means no matching
end-to-end evidence in this table. An observed refusal does not imply
that an earlier code path was measured. “No marker” refers only to the
harmless script or backend that fixture instruments.
Proxy matrix rows record the shim command and the measured outcome.
For Git inputs, a successful exit without a proxy finding does not show
what ran. The [proxy coverage matrix](install-hooks.md#measured-coverage)
compares those observations against the separate package-manager checks.

<!-- protection-contract:start -->

| Command | Layer | Fixture scenario | Checkout observation | Case |
| --- | --- | --- | --- | --- |
| `bun install --frozen-lockfile` | Action scripts before Bun | Clean text lock, no legacy lock | Scan and guard passed, Bun installed the clean package | `action-bun-clean` |
| `bun install --frozen-lockfile` | Action lockfile guard | Text lock and a legacy-lock symlink | Guard refused. Install not invoked. Legacy precedence not tested | `action-bun-shadow-guard` |
| `npm ci` | Action scripts before npm | Scan only package-lock.json with shrinkwrap present | Scan passed with zero queries, npm installed the blocked version | `action-npm-shadow` |
| `npm ci` | Action lockfile guard | npm-shrinkwrap.json exists | Guard refused. Install not invoked | `action-npm-shadow-guard` |
| `pip install --target site -r requirements.txt` | Action scripts before pip | Clean pin | Scan passed, pip installed the clean package | `action-pip-clean` |
| `pip install --target site -r requirements.txt` | Action scripts before pip | Direct and transitive versions both pinned | Scan refused. Install not invoked | `action-pip-full-pins` |
| `pip install --target site -r requirements.txt` | Action scripts before pip | Pinned direct requirement, unlisted transitive dependency | Scan passed, pip installed the unscanned blocked dependency | `action-pip-transitive` |
| `bun install` | Scanner not configured | Install the packed scanner | Scanner installed before activation | `bun-bootstrap` |
| `bun install --frozen-lockfile` | Bun scanner | Blocked registry version | Scanner refused. Package not linked into node_modules | `bun-frozen` |
| `bun install` | Bun scanner | Blocked registry version | Scanner refused. Package not linked into node_modules | `bun-install` |
| `bun add PACKAGE@VERSION` | Bun scanner | Blocked version, default v1 report | Scanner refused. Package not linked into node_modules | `bun-v1` |
| `bun add PACKAGE@VERSION` | Bun scanner | fresh: clean package | Package installed | `install-bun-clean` |
| `bun add PACKAGE@VERSION` | Bun scanner | feed down: OSV allows package | Feed warning, package installed | `install-bun-feed-down` |
| `bun add PACKAGE@VERSION` | Bun scanner | fresh: high vulnerability | Fastvuln refused | `install-bun-high` |
| `bun add PACKAGE@VERSION` | Bun scanner | missing, sync failing | Fastvuln refused | `install-bun-missing` |
| `bun add PACKAGE@VERSION` | Bun scanner | stale, sync failing | Fastvuln refused | `install-bun-stale` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | fresh: clean package | Package installed | `install-npm-clean` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | feed down: OSV allows package | Feed warning, package installed | `install-npm-feed-down` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | fresh: high vulnerability | Fastvuln refused | `install-npm-high` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | missing, sync failing | Fastvuln refused | `install-npm-missing` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | stale, sync failing | Fastvuln refused | `install-npm-stale` |
| `fastvuln pip install --target site PACKAGE==VERSION` | CLI wrapper | fresh: clean package | Package installed | `install-pip-clean` |
| `fastvuln pip install --target site PACKAGE==VERSION` | CLI wrapper | feed down: OSV allows package | Feed warning, package installed | `install-pip-feed-down` |
| `fastvuln pip install --target site PACKAGE==VERSION` | CLI wrapper | fresh: high vulnerability | Fastvuln refused | `install-pip-high` |
| `fastvuln pip install --target site PACKAGE==VERSION` | CLI wrapper | missing, sync failing | Fastvuln refused | `install-pip-missing` |
| `fastvuln pip install --target site PACKAGE==VERSION` | CLI wrapper | stale, sync failing | Fastvuln refused | `install-pip-stale` |
| `pnpm add PACKAGE@VERSION` | pnpm hook | fresh: clean package | Package installed | `install-pnpm-clean` |
| `pnpm add PACKAGE@VERSION` | pnpm hook | feed down: OSV allows package | Feed warning, package installed | `install-pnpm-feed-down` |
| `pnpm add PACKAGE@VERSION` | pnpm hook | fresh: high vulnerability | Fastvuln refused | `install-pnpm-high` |
| `pnpm add PACKAGE@VERSION` | pnpm hook | missing, sync failing | Fastvuln refused | `install-pnpm-missing` |
| `pnpm add PACKAGE@VERSION` | pnpm hook | stale, sync failing | Fastvuln refused | `install-pnpm-stale` |
| `poetry add PACKAGE==VERSION` | Poetry plugin | fresh: clean package | Package installed | `install-poetry-clean` |
| `poetry add PACKAGE==VERSION` | Poetry plugin | feed down: OSV allows package | Feed warning, package installed | `install-poetry-feed-down` |
| `poetry add PACKAGE==VERSION` | Poetry plugin | fresh: high vulnerability | Fastvuln refused | `install-poetry-high` |
| `poetry add PACKAGE==VERSION` | Poetry plugin | missing, sync failing | Fastvuln refused | `install-poetry-missing` |
| `poetry add PACKAGE==VERSION` | Poetry plugin | stale, sync failing | Fastvuln refused | `install-poetry-stale` |
| `fastvuln uv add PACKAGE==VERSION` | CLI wrapper | fresh: clean package | Package installed | `install-uv-clean` |
| `fastvuln uv add PACKAGE==VERSION` | CLI wrapper | feed down: OSV allows package | Feed warning, package installed | `install-uv-feed-down` |
| `fastvuln uv add PACKAGE==VERSION` | CLI wrapper | fresh: high vulnerability | Fastvuln refused | `install-uv-high` |
| `fastvuln uv add PACKAGE==VERSION` | CLI wrapper | missing, sync failing | Fastvuln refused | `install-uv-missing` |
| `fastvuln uv add PACKAGE==VERSION` | CLI wrapper | stale, sync failing | Fastvuln refused | `install-uv-stale` |
| `fastvuln npm add PACKAGE@VERSION` | CLI wrapper | Blocked registry version | Fastvuln refused | `npm-add` |
| `fastvuln npm install -g` | CLI wrapper | Bare global install from a project | Fastvuln refused before install | `npm-bare-global` |
| `fastvuln npm ci` | CLI wrapper | Blocked registry version | Fastvuln refused | `npm-ci` |
| `fastvuln npm install-ci-test` | CLI wrapper | Blocked version in existing lock | Fastvuln refused. No lifecycle or project test marker | `npm-ci-test` |
| `fastvuln npm cit` | CLI wrapper | Blocked version in existing lock | Fastvuln refused. No lifecycle or project test marker | `npm-cit` |
| `fastvuln npm clean-install-test` | CLI wrapper | Blocked version in existing lock | Fastvuln refused. No lifecycle or project test marker | `npm-clean-install-test-alias` |
| `fastvuln npm install -g --depth 0` | CLI wrapper | Global install with an option value and no package | Fastvuln found no package to check. Global install did not start | `npm-empty-global-preview` |
| `fastvuln npm install -g PACKAGE@VERSION` | CLI wrapper | Blocked registry version | Fastvuln refused | `npm-global` |
| `fastvuln npm --location global install PACKAGE@VERSION` | CLI wrapper | Separated global location before subcommand | Fastvuln refused before global install | `npm-global-location` |
| `fastvuln npm install --location global PACKAGE@VERSION` | CLI wrapper | Separated global location after subcommand | Fastvuln refused before global install | `npm-global-location-after` |
| `fastvuln npm --location=global install PACKAGE@VERSION` | CLI wrapper | Inline global location before subcommand | Fastvuln refused before global install | `npm-global-location-inline` |
| `fastvuln npm install --location=global PACKAGE@VERSION` | CLI wrapper | Inline global location after subcommand | Fastvuln refused before global install | `npm-global-location-inline-after` |
| `fastvuln npm i PACKAGE@VERSION` | CLI wrapper | Blocked registry version | Fastvuln refused | `npm-i` |
| `fastvuln npm installTest PACKAGE@VERSION` | CLI wrapper | Blocked version, preview needed | Fastvuln refused. No lifecycle or project test marker | `npm-install-test-camel-alias` |
| `fastvuln npm it PACKAGE@VERSION` | CLI wrapper | Blocked version, preview needed | Fastvuln refused. No lifecycle or project test marker | `npm-it-preview` |
| `fastvuln npm --depth 1 install PACKAGE@VERSION` | CLI wrapper | Unmodeled value-taking option before install | Fastvuln refused before install | `npm-leading-depth` |
| `fastvuln npm -g install PACKAGE@VERSION` | CLI wrapper | Short global option before subcommand | Fastvuln refused before global install | `npm-leading-global` |
| `fastvuln npm --fastvuln-test-unknown value install PACKAGE@VERSION` | CLI wrapper | Unknown option before install | Fastvuln refused before install | `npm-leading-unknown` |
| `fastvuln npm install --package-lock-only` | CLI wrapper | Lockfile-only request | Wrote and checked the lockfile. No package or project lifecycle ran | `npm-lock-only-preview` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | Child node_modules selects a root without a manifest | Fastvuln refused before install. No package or lockfile created in the child | `npm-manifestless-child` |
| `fastvuln npm install` | CLI wrapper | Matching root range with a newer manifest timestamp | Clean package installed. npm logs show a preview followed by frozen replay | `npm-matching-lock-preview` |
| `fastvuln npm ci` | CLI wrapper | Brace-matched member with clean child lock and blocked workspace lock | Fastvuln refused from the member directory. Install did not start | `npm-member-brace-ancestor` |
| `fastvuln npm install` | CLI wrapper | Matching root lock omits a blocked transitive dependency | Preview found the blocked dependency. No lifecycle markers and original lock restored | `npm-missing-lock-transitive` |
| `fastvuln npm install` | CLI wrapper | Newer lock records a version outside the root range | Fastvuln refused after preview. No lifecycle marker and original inputs restored | `npm-newer-unsatisfied-lock` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | No package.json in directory or ancestors | Fastvuln refused before install | `npm-no-manifest` |
| `fastvuln npm install --no-package-lock PACKAGE@VERSION` | CLI wrapper | Lock disabled in CLI | Refused without starting the install | `npm-no-package-lock` |
| `fastvuln npm --no-save install PACKAGE@VERSION` | CLI wrapper | Old clean lock and blocked explicit add | Fastvuln refused the preview. Files restored | `npm-no-save` |
| `fastvuln npm --no-save install PACKAGE@VERSION` | CLI wrapper | Allowed add with no-save | Package installed without saving changes | `npm-no-save-clean` |
| `fastvuln npm install --no-save fv-preview-blocked@latest` | CLI wrapper | Original lock and new tag point to a different release than the preview | Installed the judged release. Restored the original manifest and lock byte for byte | `npm-no-save-rollover` |
| `fastvuln npm install --package-lock=false PACKAGE@VERSION` | CLI wrapper | Lock disabled in CLI | Refused without starting the install | `npm-package-lock-false` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | Lock disabled in project .npmrc | Refused without starting the install | `npm-package-lock-project-config` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | Lock disabled in user .npmrc | Refused without starting the install | `npm-package-lock-user-config` |
| `fastvuln npm --pre ./target ci` | CLI wrapper | Abbreviated prefix | Refused without starting the install | `npm-prefix-abbrev` |
| `fastvuln npm ci --prefi=./target` | CLI wrapper | Inline abbreviated prefix | Refused without starting the install | `npm-prefix-abbrev-inline` |
| `fastvuln npm ci -C./target` | CLI wrapper | Attached short prefix | Refused without starting the install | `npm-prefix-attached` |
| `fastvuln npm ci --prefix ./target` | CLI wrapper | Separate long prefix | Refused without starting the install | `npm-prefix-ci` |
| `fastvuln npm ci` | CLI wrapper | Prefix from npm configuration environment | Refused without starting the install | `npm-prefix-env` |
| `fastvuln npm ci --prefix=./target` | CLI wrapper | Inline long prefix | Refused without starting the install | `npm-prefix-inline` |
| `fastvuln npm -C ./target install PACKAGE@VERSION` | CLI wrapper | Separate short prefix | Refused without starting the install | `npm-prefix-preview` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | project .npmrc sets prefix in local mode | Plain npm stayed in the current project. Fastvuln refused the blocked dependency | `npm-prefix-project-config` |
| `fastvuln npm ci -C=./target` | CLI wrapper | Inline short prefix | Refused without starting the install | `npm-prefix-short-inline` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | user .npmrc sets prefix in local mode | Plain npm stayed in the current project. Fastvuln refused the blocked dependency | `npm-prefix-user-config` |
| `fastvuln npm install` | CLI wrapper | Blocked version, preview needed | Fastvuln refused. No lifecycle or project test marker | `npm-preview-blocked` |
| `fastvuln npm install` | CLI wrapper | Clean registry version | Dependency and project lifecycle ran on install | `npm-preview-clean` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | project .npmrc sets location=global | Fastvuln refused before global install | `npm-project-global-config` |
| `fastvuln npm --save=false install PACKAGE@VERSION` | CLI wrapper | Old clean lock and blocked explicit add | Fastvuln refused the preview. Files restored | `npm-save-false` |
| `npm install PACKAGE@VERSION` | PATH shim and CLI wrapper | Blocked registry version | Fastvuln refused | `npm-shim` |
| `fastvuln npm ci` | CLI wrapper | Standalone child under a brace workspace declaration | Checked the child lock and installed the package | `npm-standalone-brace-ancestor` |
| `fastvuln npm ci` | CLI wrapper | Strict mode, no-version lock entry | Local dependency installed without a skip warning | `npm-strict-skip` |
| `fastvuln npm install-test` | CLI wrapper | Blocked version in existing lock | Fastvuln refused. No lifecycle or project test marker | `npm-test-current` |
| `fastvuln npm install-test PACKAGE@VERSION` | CLI wrapper | Blocked version, preview needed | Fastvuln refused. No lifecycle or project test marker | `npm-test-preview` |
| `fastvuln npm install-test` | CLI wrapper | Clean registry version | Install lifecycle ran. Project test ran once | `npm-test-preview-clean` |
| `fastvuln npm install --depth 1 PACKAGE@VERSION` | CLI wrapper | Depth option after install | Fastvuln checked the plan and refused the blocked package | `npm-trailing-depth` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper | user .npmrc sets location=global | Fastvuln refused before global install | `npm-user-global-config` |
| `fastvuln npm install` | CLI wrapper | Newer workspace lock no longer satisfies the member range | Fastvuln refused after preview. No install marker and original inputs restored | `npm-workspace-lock` |
| `fastvuln npm install -w member PACKAGE@VERSION` | CLI wrapper | Blocked add in workspace member | Fastvuln refused. Root and member files restored byte for byte | `npm-workspace-preview` |
| `fastvuln pip install --target site -r requirements.txt` | CLI wrapper | Requirements with a user hash | Pinned wheel installed | `pip-requirements` |
| `pip install --target site PACKAGE==VERSION` | PATH shim and CLI wrapper | Blocked registry version | Fastvuln refused | `pip-shim` |
| `pip3 install --target site PACKAGE==VERSION` | PATH shim and CLI wrapper | Blocked registry version | Fastvuln refused | `pip3-shim` |
| `pnpm install --frozen-lockfile` | pnpm hook | Frozen lock with blocked version | Hook refused. Package not linked into node_modules | `pnpm-frozen` |
| `pnpm install --ignore-pnpmfile` | Hook bypass | Manifest with blocked version | Blocked fixture installed | `pnpm-ignore` |
| `pnpm install` | pnpm hook | Strict requested, local directory dependency | Local dependency installed without a skip warning | `pnpm-local` |
| `poetry install` | Poetry plugin | Strict requested, local directory dependency | Local dependency built and installed without a verdict | `poetry-local` |
| `poetry install --no-root` | Poetry plugin | No eligible dependency operations | No dependency verdict and no root build marker | `poetry-no-root` |
| `poetry install` | Poetry plugin | No eligible dependency operations | Root build ran without a dependency verdict | `poetry-root` |
| `bun add URL` | PATH shim and opt-in proxy | Direct tarball / wheel URL | Proxy refused before the fixture delivered the package file | `proxy-matrix-bun-direct-tarball-wheel-url` |
| `bun add GIT_URL` | PATH shim and opt-in proxy | Git dependency | Command succeeded without a proxy finding. Package code not measured | `proxy-matrix-bun-git-dependency` |
| `bun install --frozen-lockfile` | PATH shim and opt-in proxy | Lockfile install | Proxy refused before the fixture delivered the package file | `proxy-matrix-bun-lockfile-install` |
| `bun add PACKAGE@VERSION` | PATH shim and opt-in proxy | NO_PROXY bypass | Proxy refused before the fixture delivered the package file | `proxy-matrix-bun-no-proxy-bypass` |
| `bun add PACKAGE@VERSION` | PATH shim and opt-in proxy | Private registry declared | Proxy refused before the fixture delivered the package file | `proxy-matrix-bun-private-registry-declared` |
| `bun add PACKAGE@VERSION` | PATH shim and opt-in proxy | Private registry not declared | Fixture delivered the package file without a proxy refusal | `proxy-matrix-bun-private-registry-not-declared` |
| `bun add PACKAGE@VERSION` | PATH shim and opt-in proxy | Redirect | Proxy refused before the fixture delivered the package file | `proxy-matrix-bun-redirect` |
| `bun add PACKAGE@VERSION` | PATH shim and opt-in proxy | Registry by IP | Fixture delivered the package file without a proxy refusal | `proxy-matrix-bun-registry-by-ip` |
| `bun add PACKAGE@VERSION` | PATH shim and opt-in proxy | Warm cache | Command succeeded without a target transfer or proxy verdict | `proxy-matrix-bun-warm-cache` |
| `npm install URL` | PATH shim and opt-in proxy | Direct tarball / wheel URL | Proxy refused before the fixture delivered the package file | `proxy-matrix-npm-direct-tarball-wheel-url` |
| `npm install GIT_URL` | PATH shim and opt-in proxy | Git dependency | Command succeeded without a proxy finding. Package code not measured | `proxy-matrix-npm-git-dependency` |
| `npm ci` | PATH shim and opt-in proxy | Lockfile install | Proxy refused before the fixture delivered the package file | `proxy-matrix-npm-lockfile-install` |
| `npm install PACKAGE@VERSION` | PATH shim and opt-in proxy | NO_PROXY bypass | Proxy refused before the fixture delivered the package file | `proxy-matrix-npm-no-proxy-bypass` |
| `npm install PACKAGE@VERSION` | PATH shim and opt-in proxy | Private registry declared | Proxy refused before the fixture delivered the package file | `proxy-matrix-npm-private-registry-declared` |
| `npm install PACKAGE@VERSION` | PATH shim and opt-in proxy | Private registry not declared | Fixture delivered the package file without a proxy refusal | `proxy-matrix-npm-private-registry-not-declared` |
| `npm install PACKAGE@VERSION` | PATH shim and opt-in proxy | Redirect | Proxy refused before the fixture delivered the package file | `proxy-matrix-npm-redirect` |
| `npm install PACKAGE@VERSION` | PATH shim and opt-in proxy | Registry by IP | Fixture delivered the package file without a proxy refusal | `proxy-matrix-npm-registry-by-ip` |
| `npm install PACKAGE@VERSION` | PATH shim and opt-in proxy | Warm cache | Command succeeded without a target transfer or proxy verdict | `proxy-matrix-npm-warm-cache` |
| `npx --yes --package URL PACKAGE` | PATH shim and opt-in proxy | Direct tarball / wheel URL | Proxy refused before the fixture delivered the package file | `proxy-matrix-npx-direct-tarball-wheel-url` |
| `npx --yes --package GIT_URL PACKAGE` | PATH shim and opt-in proxy | Git dependency | Command succeeded without a proxy finding. Package code not measured | `proxy-matrix-npx-git-dependency` |
| `npx --yes --package PACKAGE@VERSION PACKAGE` | PATH shim and opt-in proxy | NO_PROXY bypass | Proxy refused before the fixture delivered the package file | `proxy-matrix-npx-no-proxy-bypass` |
| `npx --yes --package PACKAGE@VERSION PACKAGE` | PATH shim and opt-in proxy | Private registry declared | Proxy refused before the fixture delivered the package file | `proxy-matrix-npx-private-registry-declared` |
| `npx --yes --package PACKAGE@VERSION PACKAGE` | PATH shim and opt-in proxy | Private registry not declared | Fixture delivered the package file without a proxy refusal | `proxy-matrix-npx-private-registry-not-declared` |
| `npx --yes --package PACKAGE@VERSION PACKAGE` | PATH shim and opt-in proxy | Redirect | Proxy refused before the fixture delivered the package file | `proxy-matrix-npx-redirect` |
| `npx --yes --package PACKAGE@VERSION PACKAGE` | PATH shim and opt-in proxy | Registry by IP | Fixture delivered the package file without a proxy refusal | `proxy-matrix-npx-registry-by-ip` |
| `npx --yes --package PACKAGE@VERSION PACKAGE` | PATH shim and opt-in proxy | Warm cache | Command succeeded without a target transfer or proxy verdict | `proxy-matrix-npx-warm-cache` |
| `pip install --target site URL` | PATH shim and opt-in proxy | Direct tarball / wheel URL | Proxy refused before the fixture delivered the package file | `proxy-matrix-pip-direct-tarball-wheel-url` |
| `pip install --target site GIT_URL` | PATH shim and opt-in proxy | Git dependency | Command succeeded without a proxy finding. Package code not measured | `proxy-matrix-pip-git-dependency` |
| `pip install --target site --require-hashes -r requirements.txt` | PATH shim and opt-in proxy | Lockfile install | Proxy refused before the fixture delivered the package file | `proxy-matrix-pip-lockfile-install` |
| `pip install --target site PACKAGE==VERSION` | PATH shim and opt-in proxy | NO_PROXY bypass | Proxy refused before the fixture delivered the package file | `proxy-matrix-pip-no-proxy-bypass` |
| `pip install --target site PACKAGE==VERSION` | PATH shim and opt-in proxy | Private registry declared | Proxy refused before the fixture delivered the package file | `proxy-matrix-pip-private-registry-declared` |
| `pip install --target site PACKAGE==VERSION` | PATH shim and opt-in proxy | Private registry not declared | Fixture delivered the package file without a proxy refusal | `proxy-matrix-pip-private-registry-not-declared` |
| `pip install --target site PACKAGE==VERSION` | PATH shim and opt-in proxy | Redirect | Proxy refused before the fixture delivered the package file | `proxy-matrix-pip-redirect` |
| `pip install --target site PACKAGE==VERSION` | PATH shim and opt-in proxy | Registry by IP | Fixture delivered the package file without a proxy refusal | `proxy-matrix-pip-registry-by-ip` |
| `pip install --target site PACKAGE==VERSION` | PATH shim and opt-in proxy | Warm cache | Command succeeded without a target transfer or proxy verdict | `proxy-matrix-pip-warm-cache` |
| `pnpm add PACKAGE@URL` | PATH shim and opt-in proxy | Direct tarball / wheel URL | Proxy refused before the fixture delivered the package file | `proxy-matrix-pnpm-direct-tarball-wheel-url` |
| `pnpm add GIT_URL` | PATH shim and opt-in proxy | Git dependency | Command succeeded without a proxy finding. Package code not measured | `proxy-matrix-pnpm-git-dependency` |
| `pnpm install --frozen-lockfile` | PATH shim and opt-in proxy | Lockfile install | Proxy refused before the fixture delivered the package file | `proxy-matrix-pnpm-lockfile-install` |
| `pnpm add PACKAGE@VERSION` | PATH shim and opt-in proxy | NO_PROXY bypass | Proxy refused before the fixture delivered the package file | `proxy-matrix-pnpm-no-proxy-bypass` |
| `pnpm add PACKAGE@VERSION` | PATH shim and opt-in proxy | Private registry declared | Proxy refused before the fixture delivered the package file | `proxy-matrix-pnpm-private-registry-declared` |
| `pnpm add PACKAGE@VERSION` | PATH shim and opt-in proxy | Private registry not declared | Fixture delivered the package file without a proxy refusal | `proxy-matrix-pnpm-private-registry-not-declared` |
| `pnpm add PACKAGE@VERSION` | PATH shim and opt-in proxy | Redirect | Proxy refused before the fixture delivered the package file | `proxy-matrix-pnpm-redirect` |
| `pnpm add PACKAGE@VERSION` | PATH shim and opt-in proxy | Registry by IP | Fixture delivered the package file without a proxy refusal | `proxy-matrix-pnpm-registry-by-ip` |
| `pnpm add PACKAGE@VERSION` | PATH shim and opt-in proxy | Warm cache | Command succeeded without a target transfer or proxy verdict | `proxy-matrix-pnpm-warm-cache` |
| `poetry -v add URL` | PATH shim and opt-in proxy | Direct tarball / wheel URL | Proxy refused before the fixture delivered the package file | `proxy-matrix-poetry-direct-tarball-wheel-url` |
| `poetry -v add GIT_URL` | PATH shim and opt-in proxy | Git dependency | Command succeeded without a proxy finding. Package code not measured | `proxy-matrix-poetry-git-dependency` |
| `poetry install` | PATH shim and opt-in proxy | Lockfile install | Proxy refused before the fixture delivered the package file | `proxy-matrix-poetry-lockfile-install` |
| `poetry -v add PACKAGE==VERSION` | PATH shim and opt-in proxy | NO_PROXY bypass | Proxy refused before the fixture delivered the package file | `proxy-matrix-poetry-no-proxy-bypass` |
| `poetry -v add PACKAGE==VERSION` | PATH shim and opt-in proxy | Private registry declared | Proxy refused before the fixture delivered the package file | `proxy-matrix-poetry-private-registry-declared` |
| `poetry -v add PACKAGE==VERSION` | PATH shim and opt-in proxy | Private registry not declared | Fixture delivered the package file without a proxy refusal | `proxy-matrix-poetry-private-registry-not-declared` |
| `poetry -v add PACKAGE==VERSION` | PATH shim and opt-in proxy | Redirect | Proxy refused before the fixture delivered the package file | `proxy-matrix-poetry-redirect` |
| `poetry -v add PACKAGE==VERSION` | PATH shim and opt-in proxy | Registry by IP | Fixture delivered the package file without a proxy refusal | `proxy-matrix-poetry-registry-by-ip` |
| `poetry -v add PACKAGE==VERSION` | PATH shim and opt-in proxy | Warm cache | Command succeeded without a target transfer or proxy verdict | `proxy-matrix-poetry-warm-cache` |
| `uv add URL` | PATH shim and opt-in proxy | Direct tarball / wheel URL | Proxy refused before the fixture delivered the package file | `proxy-matrix-uv-direct-tarball-wheel-url` |
| `uv add GIT_URL` | PATH shim and opt-in proxy | Git dependency | Command succeeded without a proxy finding. Package code not measured | `proxy-matrix-uv-git-dependency` |
| `uv sync --locked` | PATH shim and opt-in proxy | Lockfile install | Proxy refused before the fixture delivered the package file | `proxy-matrix-uv-lockfile-install` |
| `uv add PACKAGE==VERSION` | PATH shim and opt-in proxy | NO_PROXY bypass | Proxy refused before the fixture delivered the package file | `proxy-matrix-uv-no-proxy-bypass` |
| `uv add PACKAGE==VERSION` | PATH shim and opt-in proxy | Private registry declared | Proxy refused before the fixture delivered the package file | `proxy-matrix-uv-private-registry-declared` |
| `uv add PACKAGE==VERSION` | PATH shim and opt-in proxy | Private registry not declared | Fixture delivered the package file without a proxy refusal | `proxy-matrix-uv-private-registry-not-declared` |
| `uv add PACKAGE==VERSION` | PATH shim and opt-in proxy | Redirect | Proxy refused before the fixture delivered the package file | `proxy-matrix-uv-redirect` |
| `uv add PACKAGE==VERSION` | PATH shim and opt-in proxy | Registry by IP | Fixture delivered the package file without a proxy refusal | `proxy-matrix-uv-registry-by-ip` |
| `uv add PACKAGE==VERSION` | PATH shim and opt-in proxy | Warm cache | Command succeeded without a target transfer or proxy verdict | `proxy-matrix-uv-warm-cache` |
| `uvx --from URL PACKAGE` | PATH shim and opt-in proxy | Direct tarball / wheel URL | Proxy refused before the fixture delivered the package file | `proxy-matrix-uvx-direct-tarball-wheel-url` |
| `uvx --from GIT_URL PACKAGE` | PATH shim and opt-in proxy | Git dependency | Command succeeded without a proxy finding. Package code not measured | `proxy-matrix-uvx-git-dependency` |
| `uvx --from PACKAGE==VERSION PACKAGE` | PATH shim and opt-in proxy | NO_PROXY bypass | Proxy refused before the fixture delivered the package file | `proxy-matrix-uvx-no-proxy-bypass` |
| `uvx --from PACKAGE==VERSION PACKAGE` | PATH shim and opt-in proxy | Private registry declared | Proxy refused before the fixture delivered the package file | `proxy-matrix-uvx-private-registry-declared` |
| `uvx --from PACKAGE==VERSION PACKAGE` | PATH shim and opt-in proxy | Private registry not declared | Fixture delivered the package file without a proxy refusal | `proxy-matrix-uvx-private-registry-not-declared` |
| `uvx --from PACKAGE==VERSION PACKAGE` | PATH shim and opt-in proxy | Redirect | Proxy refused before the fixture delivered the package file | `proxy-matrix-uvx-redirect` |
| `uvx --from PACKAGE==VERSION PACKAGE` | PATH shim and opt-in proxy | Registry by IP | Fixture delivered the package file without a proxy refusal | `proxy-matrix-uvx-registry-by-ip` |
| `uvx --from PACKAGE==VERSION PACKAGE` | PATH shim and opt-in proxy | Warm cache | Command succeeded without a target transfer or proxy verdict | `proxy-matrix-uvx-warm-cache` |
| `yarn add PACKAGE@URL` | PATH shim and opt-in proxy | Direct tarball / wheel URL | Proxy refused before the fixture delivered the package file | `proxy-matrix-yarn-direct-tarball-wheel-url` |
| `yarn add PACKAGE@GIT_URL` | PATH shim and opt-in proxy | Git dependency | Command succeeded without a proxy finding. Package code not measured | `proxy-matrix-yarn-git-dependency` |
| `yarn install --immutable` | PATH shim and opt-in proxy | Lockfile install | Proxy refused before the fixture delivered the package file | `proxy-matrix-yarn-lockfile-install` |
| `yarn add PACKAGE@VERSION` | PATH shim and opt-in proxy | Private registry declared | Proxy refused before the fixture delivered the package file | `proxy-matrix-yarn-private-registry-declared` |
| `yarn add PACKAGE@VERSION` | PATH shim and opt-in proxy | Private registry not declared | Fixture delivered the package file without a proxy refusal | `proxy-matrix-yarn-private-registry-not-declared` |
| `yarn add PACKAGE@VERSION` | PATH shim and opt-in proxy | Redirect | Proxy refused before the fixture delivered the package file | `proxy-matrix-yarn-redirect` |
| `yarn add PACKAGE@VERSION` | PATH shim and opt-in proxy | Registry by IP | Fixture delivered the package file without a proxy refusal | `proxy-matrix-yarn-registry-by-ip` |
| `yarn add PACKAGE@VERSION` | PATH shim and opt-in proxy | Warm cache | Command succeeded without a target transfer or proxy verdict | `proxy-matrix-yarn-warm-cache` |
| `fastvuln npm exec --yes -- PACKAGE@VERSION` | Opt-in proxy | proxy, cold cache: npm exec of malware refused at the download | Refusal before artifact transfer | `proxy-npm-npm-exec` |
| `fastvuln npm install PACKAGE@VERSION` | CLI wrapper, proxy enabled | proxy, warm cache: the pre-install check still refuses | Wrapper refused without an artifact transfer | `proxy-npm-warm-check` |
| `fastvuln npx --yes PACKAGE@VERSION` | CLI wrapper, proxy enabled | proxy, cold cache: malware refused before the command | Refused before the command ran or the fixture delivered the package | `proxy-npx-cold` |
| `fastvuln npx --yes PACKAGE@VERSION` | Opt-in proxy | proxy still refuses downloads with the pre-check off | Refusal before artifact transfer | `proxy-npx-npx-download` |
| `fastvuln npx --yes PACKAGE@VERSION` | CLI wrapper, proxy enabled | proxy, warm cache: pre-check refuses before the command | Refused before the command ran or the fixture delivered the package | `proxy-npx-warm-check` |
| `fastvuln pip download --no-deps -d out PACKAGE==VERSION` | Opt-in proxy | proxy, cold cache: pip download of malware refused | Refusal before artifact transfer | `proxy-pip-pip-download` |
| `fastvuln pip install --no-cache-dir --target site PACKAGE==VERSION` | Opt-in proxy | proxy: pip preview and staging each download through it | Preview and staging transfers seen by proxy | `proxy-pip-pip-stage` |
| `fastvuln pip install --target site PACKAGE==VERSION` | CLI wrapper, proxy enabled | proxy, warm cache: the pre-install check still refuses | Wrapper refused without an artifact transfer | `proxy-pip-warm-check` |
| `fastvuln uv pip install --target site PACKAGE==VERSION` | Opt-in proxy | proxy: uv pip preview refuses malware before a download | Refusal before artifact transfer | `proxy-uv-uv-pip-preview` |
| `fastvuln uv run --no-project --with PACKAGE==VERSION python -c print('ran python')` | Opt-in proxy | proxy-only: uv run --with malware refused at the download | Refusal before artifact transfer | `proxy-uv-uv-with` |
| `fastvuln uv add PACKAGE==VERSION` | CLI wrapper, proxy enabled | proxy, warm cache: the pre-install check still refuses | Wrapper refused without an artifact transfer | `proxy-uv-warm-check` |
| `fastvuln uvx --from PACKAGE==VERSION PACKAGE` | CLI wrapper, proxy enabled | proxy, cold cache: malware refused before the command | Refused before the command ran or the fixture delivered the package | `proxy-uvx-cold` |
| `fastvuln uvx --from PACKAGE==VERSION PACKAGE` | CLI wrapper, proxy enabled | proxy, warm cache: pre-check refuses before the command | Refused before the command ran or the fixture delivered the package | `proxy-uvx-warm-check` |
| `fastvuln npm create --yes PACKAGE@VERSION` | CLI wrapper, proxy off | create initializer, blocked package | Refused before lifecycle or executable markers | `runner-npm-create-initializer-blocked` |
| `fastvuln npm create --yes PACKAGE@VERSION` | CLI wrapper, proxy off | create initializer, clean package | Install lifecycle and executable ran after the check | `runner-npm-create-initializer-clean` |
| `fastvuln npm -p exec --yes -- PACKAGE@VERSION` | CLI wrapper, proxy off | exec after parseable shorthand, blocked package | Refused before lifecycle or executable markers | `runner-npm-exec-after-parseable-shorthand-blocked` |
| `fastvuln npm -p exec --yes -- PACKAGE@VERSION` | CLI wrapper, proxy off | exec after parseable shorthand, clean package | Install lifecycle and executable ran after the check | `runner-npm-exec-after-parseable-shorthand-clean` |
| `fastvuln npm exec --yes -- PACKAGE@VERSION child` | CLI wrapper, proxy off | exec positional, blocked package | Refused before lifecycle or executable markers | `runner-npm-exec-positional-blocked` |
| `fastvuln npm exec --yes -- PACKAGE@VERSION child` | CLI wrapper, proxy off | exec positional, clean package | Install lifecycle and executable ran after the check | `runner-npm-exec-positional-clean` |
| `fastvuln npm exec --yes --package=fv-evil@1.0.0 -- PACKAGE` | CLI wrapper, proxy off | exec with different binary, blocked package | Refused before lifecycle or executable markers | `runner-npm-exec-with-different-binary-blocked` |
| `fastvuln npm exec --yes --package=fv-clean@1.0.0 -- PACKAGE` | CLI wrapper, proxy off | exec with different binary, clean package | Install lifecycle and executable ran after the check | `runner-npm-exec-with-different-binary-clean` |
| `fastvuln npm init --yes PACKAGE@VERSION` | CLI wrapper, proxy off | init initializer, blocked package | Refused before lifecycle or executable markers | `runner-npm-init-initializer-blocked` |
| `fastvuln npm init --yes PACKAGE@VERSION` | CLI wrapper, proxy off | init initializer, clean package | Install lifecycle and executable ran after the check | `runner-npm-init-initializer-clean` |
| `fastvuln npx --yes PACKAGE@VERSION --package child` | CLI wrapper, proxy off | cold positional, blocked package | Refused before lifecycle or executable markers | `runner-npx-cold-positional-blocked` |
| `fastvuln npx --yes PACKAGE@VERSION --package child` | CLI wrapper, proxy off | cold positional, clean package | Install lifecycle and executable ran after the check | `runner-npx-cold-positional-clean` |
| `fastvuln npx --yes -p PACKAGE@VERSION PACKAGE` | CLI wrapper, proxy off | explicit package and different binary, blocked package | Refused before lifecycle or executable markers | `runner-npx-explicit-package-and-different-binary-blocked` |
| `fastvuln npx --yes -p PACKAGE@VERSION PACKAGE` | CLI wrapper, proxy off | explicit package and different binary, clean package | Install lifecycle and executable ran after the check | `runner-npx-explicit-package-and-different-binary-clean` |
| `fastvuln npx --yes PACKAGE` | CLI wrapper, proxy off | warm bare name, blocked package | Refused before lifecycle or executable markers | `runner-npx-warm-bare-name-blocked` |
| `fastvuln npx --yes PACKAGE` | CLI wrapper, proxy off | warm bare name, clean package | Executable ran after the check | `runner-npx-warm-bare-name-clean` |
| `fastvuln npx --yes PACKAGE@VERSION` | CLI wrapper, proxy off | warm positional, blocked package | Refused before lifecycle or executable markers | `runner-npx-warm-positional-blocked` |
| `fastvuln npx --yes PACKAGE@VERSION` | CLI wrapper, proxy off | warm positional, clean package | Executable ran after the check | `runner-npx-warm-positional-clean` |
| `fastvuln uv run --no-project --with PACKAGE==VERSION python -c import fv_evil; print("ran fv-evil")` | CLI wrapper, proxy off | run with overlay, blocked package | Refused before the command ran | `runner-uv-run-with-overlay-blocked` |
| `fastvuln uv run --no-project --with PACKAGE==VERSION python -c import fv_clean; print("ran fv-clean")` | CLI wrapper, proxy off | run with overlay, clean package | Executable ran after the check | `runner-uv-run-with-overlay-clean` |
| `fastvuln uv tool run PACKAGE@VERSION` | CLI wrapper, proxy off | tool run, blocked package | Refused before the command ran | `runner-uv-tool-run-blocked` |
| `fastvuln uv tool run PACKAGE@VERSION` | CLI wrapper, proxy off | tool run, clean package | Executable ran after the check | `runner-uv-tool-run-clean` |
| `fastvuln uv tool run PACKAGE@VERSION` | CLI wrapper, proxy off | tool run ignores project sources, blocked package | Refused before the command ran | `runner-uv-tool-run-ignores-project-sources-blocked` |
| `fastvuln uv tool run PACKAGE@VERSION` | CLI wrapper, proxy off | tool run ignores project sources, clean package | Executable ran after the check | `runner-uv-tool-run-ignores-project-sources-clean` |
| `fastvuln uvx --from PACKAGE==VERSION PACKAGE` | CLI wrapper, proxy off | cold, blocked package | Refused before the command ran | `runner-uvx-cold-blocked` |
| `fastvuln uvx --from PACKAGE==VERSION PACKAGE` | CLI wrapper, proxy off | cold, clean package | Executable ran after the check | `runner-uvx-cold-clean` |
| `fastvuln uvx --from PACKAGE==VERSION PACKAGE` | CLI wrapper, proxy off | harmless project config, blocked package | Refused before the command ran | `runner-uvx-harmless-project-config-blocked` |
| `fastvuln uvx --from PACKAGE==VERSION PACKAGE` | CLI wrapper, proxy off | harmless project config, clean package | Executable ran after the check | `runner-uvx-harmless-project-config-clean` |
| `fastvuln uvx --from PACKAGE==VERSION PACKAGE` | CLI wrapper, proxy off | ignores project sources, blocked package | Refused before the command ran | `runner-uvx-ignores-project-sources-blocked` |
| `fastvuln uvx --from PACKAGE==VERSION PACKAGE` | CLI wrapper, proxy off | ignores project sources, clean package | Executable ran after the check | `runner-uvx-ignores-project-sources-clean` |
| `fastvuln uvx --from PACKAGE==VERSION PACKAGE` | CLI wrapper, proxy off | warm, blocked package | Refused before the command ran | `runner-uvx-warm-blocked` |
| `fastvuln uvx --from PACKAGE==VERSION PACKAGE` | CLI wrapper, proxy off | warm, clean package | Executable ran after the check | `runner-uvx-warm-clean` |
| `fastvuln uv add --no-sync PACKAGE` | Build restriction only | Source metadata would build | Failed with no build backend marker | `uv-edit-only` |
| `fastvuln uv pip install --target site PACKAGE==VERSION` | CLI wrapper | Blocked wheel with proxy off | Fastvuln refused | `uv-pip-advisory` |
| `fastvuln uv pip install --quiet --target site PACKAGE==VERSION` | CLI wrapper | Source-only dependency | Refused. No build backend marker | `uv-pip-install` |
| `fastvuln uv remove --offline PACKAGE` | CLI wrapper | Offline, blocked dependency remains | Refused with no package transfer. Files restored | `uv-remove-offline` |
| `fastvuln uv run python -c print('ran-user-command')` | CLI wrapper | Stale project lock | Refused. User command did not run | `uv-run` |
| `uv add PACKAGE==VERSION` | PATH shim and CLI wrapper | Blocked registry version | Fastvuln refused | `uv-shim` |
| `fastvuln uv sync` | CLI wrapper | Source-only dependency | Refused. No build backend marker | `uv-sync` |
| `fastvuln uv sync --frozen` | CLI wrapper | Unselected source-only extra | Selected wheel installed | `uv-sync-frozen` |
| `fastvuln uv sync --locked` | CLI wrapper | Blocked version already installed | Fastvuln refused | `uv-sync-locked` |
| `bunx PACKAGE; npx PACKAGE` | — | Bare bootstrap launcher (no shim) | Unproven | — |
| `bun install` | — | Standalone scanner with project policy disabled | Unproven | — |
| `pnpm install; pnpm dlx` | — | Registry input in nonfrozen install or install-and-run | Unproven | — |
| `bun update; bun ci` | — | Bun commands other than the measured install and add forms | Unproven | — |
| `fastvuln npm install -- PACKAGE` | — | Argument separator before the package list | Unproven | — |
| `bun install --frozen-lockfile` | — | Bun precedence with two valid text and legacy binary locks | Unproven | — |
| `go get; go install; pipx install` | — | No fastvuln install integration | Unproven | — |
| `poetry update; poetry sync` | — | Other executor entry points | Unproven | — |
| `npm update` | — | Update may change the selected version | Unproven | — |
| `npm init; npm audit fix; npm dedupe; npm link; npm rebuild` | — | Bare init without an initializer, or commands outside the wrapper pre-check | Unproven | — |
| `npm install -g PACKAGE` | — | Bare quickstart, without a fastvuln shim | Unproven | — |
| `python -m pip install; fastvuln pip wheel` | — | Alternate launcher or build command | Unproven | — |
| `fastvuln pip install -e PATH` | — | Local editable build timing | Unproven | — |
| `fastvuln pip install -c FILE PACKAGE` | — | Separate constraint flag and path | Unproven | — |
| `uv pip sync` | — | Requirements-file sync | Unproven | — |
| `uv run --isolated; uv run --no-sync; uv run --with-editable; uv run --with-requirements` | — | Alternate run inputs | Unproven | — |
| `uv sync --script; uv run SCRIPT` | — | Standalone script environments | Unproven | — |
| `uv tool install; uv build` | — | Tool and explicit project builds | Unproven | — |
| `uv lock; uv tree; uv export; uv remove --no-sync` | — | Build restriction on resolve-only commands | Unproven | — |
| `yarn add; yarn install; yarn install --immutable; yarn dlx` | — | No local fastvuln hook or proxy in this invocation | Unproven | — |
| `bun install --frozen-lockfile; npm ci; pnpm install; uv sync; poetry install; yarn install --immutable` | — | Action followed by a locked install | Unproven | — |
| `pip install -r requirements.txt` | — | Released Action and CLI combination | Unproven | — |

<!-- protection-contract:end -->
