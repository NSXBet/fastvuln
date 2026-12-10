# ADR-0022: State the install protection boundary per command

**Status:** Proposed

## Context

Install scripts and Python build backends can run during installation or
during resolution. A lockfile scan, package-manager callback, wrapper and
download check run at different points. A nonzero tool exit or absence of
a package on disk does not prove that no package code ran.

[ADR-0017](0017-install-proxy.md) defines the download check.
[ADR-0019](0019-data-sources.md) keeps OSV required and local feeds separate.
[ADR-0020](0020-exceptions.md) scopes exceptions to advisory matches.
[ADR-0021](0021-wrapper-source-builds.md) restricts Python wrapper builds.

## Decision

The [public protection contract](../../apps/docs-web/content/protection-contract.md)
names the entry, input, decision and timing boundary for each integration.
Its generated table records what a real command did and what was observed.
Use “refused before this boundary,” not “no code ran,” unless a probe tests
the specific code path stated.

- Bun may populate its cache before its scanner runs. A fatal scanner
  result refuses the covered project install, not an earlier download.
  The probes show the package is not linked into `node_modules` after
  refusal. They do not measure install script timing.
  The configured scanner cannot protect its own installation.
- The pnpm global pnpmfile checks eligible registry manifests at
  `readPackage` and wanted lockfile entries at `preResolution`. It is
  not a fetch boundary. The probes show the refused package is not
  linked into `node_modules`, not when scripts ran. Local and
  non-registry entries can be skipped.
  Project pnpmfiles and configuration dependencies are outside it.
- The Poetry plugin checks eligible dependency operations before the
  executor runs them. It is not a bound on resolution, plugin activation,
  or root installation. With no eligible dependency operations the root
  build can still run. `--no-root` avoids that root installation.
  The check can omit already-installed, skipped operations and does
  not cover build-system requirements independently.
- Every checked, non-frozen local npm install previews with install
  lifecycle scripts disabled. A matching root does not prove that the
  lock contains every transitive dependency. npm's unfrozen install can
  repair an incomplete lock or resolve a different version, so use
  `npm ci` to install from the judged lock. For `install-test` and `it`,
  preview with `install` and replay with `install-ci-test` so the test
  phase runs only after an allow decision. Keep preview-only flags
  before the argument terminator. Explicit `ci`, `install-ci-test` and
  their aliases use the existing lock directly. A non-frozen
  lockfile-only request stops after the check without running scripts.
  Refuse unmodeled options and ambiguous option values before the
  npm subcommand with exit 2. The routing guard and the planner use
  the same parser so an option operand cannot hide an install.
  Canonicalize npm 11 commands using its exact names, aliases and
  unique prefixes, including the camel-case conversion. Use the
  canonical name for both routing and planning, and refuse a command
  whose spelling cannot be resolved.
  Read npm's effective settings once locally before planning. Treat
  an effective `location=global` like `-g` for an explicit package,
  including when it comes from npm configuration. Override global
  mode during the scratch preview. Refuse explicit prefix routing,
  including aliases, abbreviations and npm prefix environment entries.
  Do not refuse a file-based prefix by itself. The real npm local-install
  probes show that project and user npmrc prefixes do not select the
  local project. Run from the target project directory.
  Refuse disabled lockfiles with exit 2, including effective
  `package-lock=false`. A local preview must write a fresh lockfile.
  Snapshot the root manifest, lock and workspace manifests before
  preview. Capture their identity and hash immediately after preview
  and verify them before replay. For `--no-save`, leave the judged
  inputs in place until npm exits, then restore the originals even
  when npm fails. Do not roll back installed modules.
  Use npm's effective local project root and refuse implicit
  member invocations when npm selects a different root. A child with
  `node_modules` but no manifest can be npm's root despite a parent
  manifest. Require a regular `package.json` at the selected local
  root. Require an explicit global package and at least one checkable
  package in the scratch preview. npm has no global frozen install,
  so the scratch preview does not bind the final global tree. The
  registry can change between preview and install.
  Refuse unresolved routing or an incomplete workspace snapshot
  rather than handing off unchecked when the pre-check is enabled.
  Rollback checks identity and the post-preview hash without following
  the leaf, replaces ordinary paths via a same-directory rename, and
  reports paths it leaves for the user. Strict mode does not make a
  dropped, non-error lockfile skip a refusal.
- The package runner pre-check and the install proxy are separate.
  With the pre-check enabled, the npm wrapper checks `npx`, `npm exec`
  and registry initializers passed to `npm init` or `npm create`.
  It checks a verifiable installed selection or previews a new one
  with lifecycle scripts disabled, then binds execution to the
  checked selection. Bare `npm init` has no initializer to check.
  The uv wrapper checks `uvx`, `uv tool run` and supported
  `uv run --with` invocations. It selects an installed interpreter
  and verifies the executable owner. Previews use wheels by default.
  Python source opt-in retains the ADR-0021 build-code limit.
  These checks precede execution even with the proxy off. They do
  not sandbox allowed code.
- The checked pip and uv wrappers keep build restrictions during the
  preview and the install, subject to ADR-0021. A transitive pip direct
  source reference can run a build backend or `setup.py` during
  resolution despite the wheel filter. Source opt-in permits such code
  to run before the verdict. The checked pip path installs staged hashed
  archives without resolving again, not arbitrary bytes from a later
  resolution. uv resolve-only build restrictions are not advisory checks.
  In particular, `uv add --frozen` does not do the syncing-add pre-check,
  and the uvx pass-through with the pre-check disabled does not
  itself add `--no-build`.
- A shim only changes how the tool is reached. Bypassing PATH selection
  may avoid the wrapper and proxy without changing native hook behavior.
- The proxy only judges recognized requests that reach it for listed
  hosts. It does so before forwarding artifact bytes. No cache hit,
  ignored proxy, unlisted host, unrecognized artifact path or arbitrary
  other package content is covered by that guarantee. Proxy-only
  success is not proof of either delivery or code execution. The npm,
  npx, pip, uv, uvx, pnpm, Yarn 4, Bun and Poetry wrappers and shims use
  this same boundary. Native hooks and the Bun scanner remain separate.
- The Action verifies and revalidates before reading the selected
  lockfiles. A gate failure prevents a later install step only if
  the job honors it. A pinned direct requirements file is not a
  dependency closure. For full coverage at this boundary the install
  must enforce the scanned closure. Action shims are separate from the
  scan and standalone native integrations. If the gate scans only
  `package-lock.json`, reject the `npm-shrinkwrap.json` path, including
  symlinks. With it present, a package-lock-only scan may see no entries
  and npm may use different inputs. Likewise reject a competing
  `bun.lockb` path in the text-lock-only Bun workflow.

A missing or unusable mandatory OSV snapshot, absent queried ecosystem,
or no usable checker answer cannot be reported as a clean decision. Local
integrations can use a fresh last-good OSV snapshot after sync failure.
Only local install gates can allow stale data through the explicit
break-glass override, and findings still apply. The Action requires
successful origin revalidation even with a fresh cache. A missing, stale,
corrupt or failed optional feed does not satisfy OSV coverage. A verified
last-good feed can still contribute positives, but a corrupt or mismatched
feed contributes none.

Non-registry or other skipped inputs may allow the command to continue
without warning. pnpm and Poetry do not enforce the wrapper's strict mode.
Unknown verdicts other than missing OSV coverage can also pass the
pnpm or Poetry hook without warning. A CVSS v4-only advisory with no
recognized severity label is an unscored finding, not an unknown verdict.
Wrappers with proxy off and the Bun scanner warn on surfaced unknowns
unless strict. Proxy request decisions and pre-checks using the same
proxy judge refuse unknowns. The Action applies strict by default and
rejects skips in its scan. Exceptions do not repair unavailable data or
turn unknowns into answered queries.

## Evidence and change control

The default baseline is proxy off, install fatal severity high, local
strict off, Aikido on, Python source builds off, allow-stale off, and
Action scan and shim strict on. Stage 7 changes none of these defaults.

Change one of those defaults only with a reviewed ADR amendment. Before
collecting comparison data, commit the affected command, mode, platform
and version scope, pinned project corpus, minimum repetitions, pass
thresholds, rollout and rollback thresholds. That preregistration commit
must precede the evidence commit. Approval requires:

1. The same full E2E fixture matrix on the current and proposed defaults.
   Attach the matrix diff, underlying exit codes and refusal reasons,
   lifecycle and Python build marker logs, and transfer or install-step
   observations where the proposed boundary relies on them.
2. Positive and negative tests of cold and warm caches, offline and
   unavailable data, missing required shards, stale snapshots, unknown
   verdicts, failed/corrupt optional feeds, last-good snapshots and exceptions
   or opt-outs where relevant. For proxy changes, show scoped trust,
   authentication, custom registry and upstream compatibility, redirect
   handling, bypass limits and cleanup. For build changes, distinguish
   resolution from final installation. The matrix diff must not move a
   previously refused case to allowed, unchecked, or warning-only without
   an explicit approved scope decision and matching evidence. Residual
   gaps must not be used to justify a claim outside the observed scope.
3. Repeated runs of the preregistered project corpus. Report sample counts,
   p50 and p95 overhead, failures and their causes, and the change in
   refused or unchecked installs. The old default stays when preregistered
   budgets fail or evidence is absent. Approve a documented opt-out,
   rollout and rollback before updating the claim.

A documented change must cite the amendment and its preregistration,
matrix and marker evidence. The default table check requires an amendment
reference and evidence fields for any changed value. Reviewers verify the
preregistration order, relevance of the measurements and decision. A
citation alone does not authorize a default change.

Generate the observed command rows using successful named probes from
`e2e/run.ts`. Fixtures isolate manager caches and use local package
registries, OCI and optional feed fakes. The full CI E2E checks the rendered
table against the page and rejects missing, duplicate, failed and
undeclared observations. Failed setup, generic nonzero results and
filtered runs do not generate publishable observations. A negative
control must demonstrate the installer or side effect actually ran,
and a blocked case must prove why and at which layer it stopped.

Checkout observations do not qualify an existing release. Before
promoting a combination to release evidence, run a loopback acceptance
suite with the exact released CLI and scanner/client artifacts, pinned
Action revision and named package-manager/platform versions. Record the
pins and the results. The proxy matrix supplies the shim argv and recorded
effects for each applicable proxy-only command. A warm cache with no
transfer and a successful exit for Git are not proof that a package was
installed or its code ran.

## Alternatives considered

A single “protected” column collapses distinct guarantees into one and
turns unchecked installs into apparent passes. A hand-edited matrix can
survive a meaningful behavior change unnoticed. Generated observations
can be diffed against a real local run, while a separate unproven state
leaves genuine gaps visible.

## Consequences

Frozen replay is a clean install. npm replaces the contents of
`node_modules` and can run root lifecycle scripts even when the
original command was an explicit add or update. Avoid concurrent
edits to the manifests and lock. Rollback does not protect writes
made before the post-preview snapshot. The wrapper does not lock
files against writes between its final check and npm reading them.

With npm 11.21.3 on Linux x64, 30 interleaved, alternating pairs of
no-change `fastvuln npm install --ignore-scripts` runs measured
250.4 ms median on the old shortcut and 374.5 ms on preview plus
frozen replay. The median paired increase was 126.4 ms. Both paths
started with one loopback registry dependency, warm npm caches,
populated `node_modules`, and the same fresh local OSV database.
This measures the small fixture, not the cost of reinstalling a
larger project.

Evidence may lag a command, tool release or platform. Mark the gap instead
of generalizing from a related command. The npm replay changes how
the checked local install runs, not the advisory policy defaults.
