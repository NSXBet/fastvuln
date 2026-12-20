<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-hero-dark.svg">
  <img src="docs/assets/banner-hero-light.svg" alt="fastvuln: check the version before it installs. Exact versions, checked offline against OSV and a malware feed, at install, in CI and from your code. Reads package-lock.json, bun.lock, pnpm-lock.yaml and yarn.lock for npm; uv.lock, poetry.lock and pinned requirements.txt for PyPI; go.mod for Go; composer.lock for PHP. The exit code is the verdict: 0 clean, 1 vulnerable or malicious, 2 no answer." width="100%">
</picture>

<p align="center">
  <a href="#what-it-does">What it does</a> &nbsp;·&nbsp;
  <a href="#install">Install</a> &nbsp;·&nbsp;
  <a href="#protect-installs">Protect installs</a> &nbsp;·&nbsp;
  <a href="#gate-ci">Gate CI</a> &nbsp;·&nbsp;
  <a href="#keep-the-database-fresh">Freshness</a> &nbsp;·&nbsp;
  <a href="#use-it-from-code">From code</a> &nbsp;·&nbsp;
  <a href="#how-it-works">How it works</a> &nbsp;·&nbsp;
  <a href="#license">License</a>
</p>

# fastvuln

fastvuln checks exact package versions at supported install boundaries and
gates CI on selected lockfiles. The
[protection contract](apps/docs-web/content/protection-contract.md) explains
what each command checks and what can run before the check.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/section-what-it-does-dark.svg">
  <img src="docs/assets/section-what-it-does-light.svg" alt="What it does: fastvuln / check · scan" width="100%">
</picture>

## What it does

fastvuln answers "is this package version vulnerable or malicious?" from
local databases. The CLI needs OSV and also checks the optional Aikido
malware feed for npm and PyPI by default. Set `FASTVULN_SOURCES=osv` to
disable Aikido. Checks use local data. A background job and install hooks
can sync it when due. See [Sources](apps/docs-web/content/sources.md).

- It evaluates the exact version against OSV's vulnerable ranges.
- It reads package-lock.json, bun.lock, pnpm-lock.yaml, yarn.lock, go.mod,
  uv.lock, poetry.lock, pinned lines of requirements.txt and composer.lock.
- It is also a Go SDK and a TypeScript client, for tools that want it built
  in.

```sh
fastvuln check npm lodash 4.17.20
fastvuln scan --strict --sync .
```

The first line checks one version. The second scans the lockfiles under a
directory and syncs the database first when it is due.
Both take `--json` for a report a script can read, and the exit code is the
verdict: 0 clean, 1 vulnerable or malicious, 2 no answer.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/section-install-dark.svg">
  <img src="docs/assets/section-install-light.svg" alt="Install: fastvuln / install.sh · mise · npm · go install" width="100%">
</picture>

## Install

On Linux and macOS, the install script downloads the release binary for
your machine, checks it against the release checksums and puts it in
`~/.local/bin`:

```sh
curl -fsSL https://raw.githubusercontent.com/NSXBet/fastvuln/main/install.sh | sh
```

Or use a package manager:

| With | Command |
|---|---|
| mise | `mise use -g github:NSXBet/fastvuln` |
| npm | `npm install -g fastvuln` |
| Go 1.26+ | `go install github.com/NSXBet/fastvuln/apps/cli/cmd/fastvuln@latest` |

With npm, `npx fastvuln ...` and `bunx fastvuln ...` run it without
installing, and it works on Windows too. The `fastvuln` package is a small
launcher: the binary comes from `@nsxbet/fastvuln-<os>-<cpu>`, installed as
an optional dependency. See [`packages/cli-npm`](packages/cli-npm).

Then download the database once:

```sh
fastvuln sync
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/section-protect-installs-dark.svg">
  <img src="docs/assets/section-protect-installs-light.svg" alt="Protect installs: fastvuln / Bun · pnpm · npm · uv · Poetry · Composer · pip" width="100%">
</picture>

## Protect installs

Package code can run during resolution as well as installation. Each
integration checks the versions it receives at its own boundary. With the
default install policy, covered checks refuse known malware, high and
critical vulnerabilities, and a missing or stale required database.

| Manager | Hook | Set up with |
|---|---|---|
| Bun | Bun's security scanner API | [`@nsxbet/fastvuln-bun-scanner`](packages/bun-scanner) in `bunfig.toml` |
| pnpm | a global pnpmfile | `fastvuln hook install pnpm` |
| npm | a wrapper: check, then run the real tool | `fastvuln npm ...` |
| uv | the same wrapper | `fastvuln uv ...` |
| Poetry | a Poetry plugin | `fastvuln hook install poetry` |
| Composer | a Composer plugin | `fastvuln hook install composer` |
| pip | the same wrapper | `fastvuln pip ...` |

To use the wrappers without thinking about them, install the shims: a
directory with `npm`, `uv`, `pip` and `pip3` that check first, then run the
real tool. Put it first on your PATH:

```sh
fastvuln shims install
```

The command prints the PATH line for your shell and the snippet for a
`mise.toml`. With mise, one file protects a whole project: see the
[mise guide](apps/docs-web/content/mise.md).

Other vulnerabilities are printed and the install goes on. The threshold
is `FASTVULN_FATAL_SEVERITY`. The full policy and settings are in
[install hooks](apps/docs-web/content/install-hooks.md).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/section-gate-ci-dark.svg">
  <img src="docs/assets/section-gate-ci-light.svg" alt="Gate CI: fastvuln / scan --strict --sync ." width="100%">
</picture>

## Gate CI

```sh
fastvuln scan --strict --sync .
```

| Exit | Meaning |
|---|---|
| 0 | clean |
| 1 | a vulnerable or malicious package |
| 2 | no answer: no database, a stale one, an unreadable lockfile |

`--strict` also exits 2 for an unknown verdict or a skipped entry, such as a
range in requirements.txt. `--json` writes a report that follows
[`docs/schema/check-output.v1.json`](docs/schema/check-output.v1.json).

Run the gate before the install and stop the job if the gate fails.
The scan reads the selected lockfile without installing dependencies.
The subsequent install must use the scanned dependency selection.
For a gate that scans only `bun.lock`, keep the legacy-lock guard:

```yaml
- uses: actions/checkout@<commit>
- uses: NSXBet/fastvuln@<commit of the v1.2.3 tag>
  with:
    version: v1.2.3
    lockfiles: bun.lock
- run: |
    test ! -e bun.lockb
    test ! -L bun.lockb
    bun install --frozen-lockfile
```

The [CI guide](apps/docs-web/content/ci.md) has the inputs, the shims for
the installs that follow, other CI systems, and what a refusal means.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/section-freshness-dark.svg">
  <img src="docs/assets/section-freshness-light.svg" alt="Keep the database fresh: fastvuln / sync · service · status" width="100%">
</picture>

## Keep the database fresh

A database the publisher has not confirmed for 2 hours is stale, and stale
is no answer (`--max-age`). The publisher confirms it every 10 minutes.

| Command | What it does |
|---|---|
| `fastvuln sync` | download the database, at most once an hour |
| `fastvuln service install` | sync in the background every 10 minutes |
| `fastvuln status` | how old the data is, and the last sync |
| `fastvuln stats` | syncs and checks: durations, phases, blocks, data age |
| `fastvuln trace` | where the time of the last commands went |

Installs and `--sync` scans also sync first when the database is due. If a
sync fails, the previous database keeps answering. More in
[Keep the database fresh](apps/docs-web/content/freshness.md).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/section-use-from-code-dark.svg">
  <img src="docs/assets/section-use-from-code-light.svg" alt="Use it from code: fastvuln / Go SDK · TypeScript client" width="100%">
</picture>

## Use it from code

Go SDK:

```sh
go get github.com/NSXBet/fastvuln/packages/fastvuln
```

A runnable example is
[`examples/embed`](packages/fastvuln/examples/embed/main.go). The report is
the CLI's `--json` output. The packages are described in
[ADR-0014](docs/adr/0014-sdk-layout.md).

| Package | Use it for |
|---|---|
| [`fastvuln`](packages/fastvuln/doc.go) | sync a local database, check batches, the report |
| [`vulndb`](packages/fastvuln/vulndb) | the engine alone, memory-mapped |
| [`lockfile`](packages/fastvuln/lockfile) | lockfiles of a source tree as queries |
| [`localdb`](packages/fastvuln/localdb) | the on-disk database `Sync` maintains |
| [`stream`](packages/fastvuln/stream) | publish and fetch bundle streams |

TypeScript: [`fastvuln-client`](packages/client) is a typed client that
runs the CLI and reads its JSON report.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/section-development-dark.svg">
  <img src="docs/assets/section-development-light.svg" alt="Development: fastvuln / mise run ci" width="100%">
</picture>

## Development

```sh
bun install --frozen-lockfile
mise run ci
mise run e2e
```

`mise run ci` runs lint, tests, typecheck and build. `mise run e2e` runs every
hook against a local registry, index and database: fresh, stale and
missing, with a working and a failing sync.

### Repository layout

A Turborepo monorepo ([ADR-0015](docs/adr/0015-monorepo-layout.md)): Go
modules join through `go.work`, the TypeScript packages through Bun
workspaces.

| Path | What |
|---|---|
| [`packages/fastvuln`](packages/fastvuln) | Go module: the SDK, the engine, the `fastvuln-build` publisher |
| [`packages/client`](packages/client) | `fastvuln-client`, a TypeScript client for the CLI |
| [`packages/bun-scanner`](packages/bun-scanner) | `@nsxbet/fastvuln-bun-scanner`, the Bun scanner |
| [`packages/cli-npm`](packages/cli-npm) | `fastvuln`, the npm launcher for the CLI |
| [`apps/cli`](apps/cli) | Go module: the `fastvuln` CLI |
| [`apps/docs-web`](apps/docs-web) | the documentation site (VitePress) |
| [`e2e`](e2e) | real package managers against a local registry, index and database |
| [`docs`](docs) | design notes, ADRs and the JSON schema |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/section-how-it-works-dark.svg">
  <img src="docs/assets/section-how-it-works-light.svg" alt="How it works: fastvuln / the engine · data path" width="100%">
</picture>

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/diagram-data-path-dark.svg">
  <img src="docs/assets/diagram-data-path-light.svg" alt="The fastvuln data path. OSV (GHSA, PyPA, OpenSSF) feeds the publisher, fastvuln-build, which runs a full build daily and a delta every 10 minutes, refuses a shrink over 2% and an older cursor, and publishes bundles to a stream: an OCI tag or an S3 prefix. Who can write the stream decides what is published. On your machine, fastvuln sync runs every 10 minutes and at install, downloads a changed bundle, checks its sha256 and size and every file's hash, and swaps it atomically into the local, memory-mapped database. The CI gate (scan --strict), the install hooks and the Go SDK answer from that database, offline, and refuse one older than --max-age, 2 hours." width="100%">
</picture>

The engine is a per-shard index, a
[MARISA trie](https://github.com/NSXBet/fbr-collections/tree/main/pkg/marisa)
([ADR-0023](docs/adr/0023-marisa-package-index.md)), that maps a package name
to a packed list of vulnerable version ranges.
Checks are exact for the queried version, and a version published after the
build is still judged correctly. Why an FST and not a bloom filter is in
[`docs/adr/0001-fst-engine.md`](docs/adr/0001-fst-engine.md).
`mise run validate` checks the engine against the real OSV dump.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/diagram-lookup-dark.svg">
  <img src="docs/assets/diagram-lookup-light.svg" alt="One lookup. fastvuln check npm lodash 4.17.20 asks the npm shard. Step 1: the MARISA trie in fst.bin maps the package name to a key ID, and the table of row ends after it gives that ID's row in ranges.bin; a name it does not hold has no advisories, so the answer is clean. Step 2: ranges.bin holds the package's vulnerable ranges, each with its boundaries in versions.dict and its advisory in advisories.dict. Step 3: the exact version is compared with each range, in the ecosystem's version order: inside one is vulnerable, exit 1; inside none is clean, exit 0. Sub-microsecond per query, no I/O, no locks. Each shard is one memory-mapped bundle: manifest.json, fst.bin, ranges.bin, versions.dict and advisories.dict." width="100%">
</picture>

Memory needed to hold npm's complete vulnerable-range catalog, by
representation (reproduce with `mise run ram-compare`):

<!-- BENCH_TABLE_START -->
| Representation | Entries | HeapAlloc | HeapInuse | Serialized | Bytes/entry | Build (ms) | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `baseline` | — | 0.27 MB | 0.66 MB | — | — | 0 | go runtime overhead with the dataset on disk but nothing loaded (floor) |
| `marisa_ranges` | 281199 ranges | 7.97 MB | 8.44 MB | 5.67 MB | 29.7 | 28246 | the engine: MARISA trie(pkg)→packed ranges blob + front-coded dicts; 229664 pkgs, 11028 versions, 234595 advisories |
| `fst_ranges` | 281199 ranges | 8.51 MB | 8.95 MB | 6.82 MB | 31.7 | 28419 | the engine before ADR-0023: vellum FST(pkg)→the same ranges blob and dicts |
| `slice_ranges` | 281199 ranges | 30.12 MB | 32.49 MB | — | 112.3 | 27669 | every vulnerable range in a flat []struct (full coverage, no lookup index) |
| `map_ranges` | 281199 ranges | 56.78 MB | 62.23 MB | — | 211.7 | 27468 | every vulnerable range in map[pkg][]struct (full coverage, naive Go map) |
| `rawjson` | 234596 records | 414.68 MB | 530.23 MB | 380.85 MB | 1853.5 | 26479 | every OSV record body in []byte — the full catalog held as-is (worst case) |
<!-- BENCH_TABLE_END -->

| If you want... | Read |
|---|---|
| How it works | [`docs/how-it-works.md`](docs/how-it-works.md) |
| Why it is built this way | [`docs/why.md`](docs/why.md) |
| The engine guide | [`docs/fst.md`](docs/fst.md) |
| Benchmarks, all 44 ecosystems | [`docs/benchmarks.md`](docs/benchmarks.md) |
| Running your own publisher | [`docs/deployment.md`](docs/deployment.md) |
| All design decisions | [`docs/adr/`](docs/adr/) |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/section-license-dark.svg">
  <img src="docs/assets/section-license-light.svg" alt="License: fastvuln / MIT" width="100%">
</picture>

## License

The fastvuln code is MIT licensed. See [LICENSE](LICENSE). OSV advisories
retain their upstream terms. Each machine downloads the Aikido feed from
Aikido's address. The data has been described as commercially licensed,
but no written licence is recorded. fastvuln treats it as non-redistributable.
Check Aikido's terms to see whether they allow your use. See
[advisory data and terms](apps/docs-web/content/sources.md#data-and-terms).
