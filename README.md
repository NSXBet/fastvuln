# fastvuln

fastvuln checks exact package versions at supported install boundaries and
gates CI on selected lockfiles. The
[protection contract](apps/docs-web/content/protection-contract.md) explains
what each command checks and what can run before the check.

## What it does

fastvuln answers "is this package version vulnerable or malicious?" from
local databases. The CLI needs OSV and also checks the optional Aikido
malware feed for npm and PyPI by default. Set `FASTVULN_SOURCES=osv` to
disable Aikido. Checks use local data. A background job and install hooks
can sync it when due. See [Sources](apps/docs-web/content/sources.md).

- It evaluates the exact version against OSV's vulnerable ranges.
- It reads package-lock.json, bun.lock, pnpm-lock.yaml, yarn.lock, go.mod,
  uv.lock, poetry.lock and pinned lines of requirements.txt.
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

## Repository layout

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

## Development

```sh
bun install --frozen-lockfile
mise run ci
mise run e2e
```

`mise run ci` runs lint, tests, typecheck and build. `mise run e2e` runs every
hook against a local registry, index and database: fresh, stale and
missing, with a working and a failing sync.

## How it works

The engine is a per-shard index, a
[MARISA trie](https://github.com/NSXBet/fbr-collections/tree/main/pkg/marisa)
([ADR-0023](docs/adr/0023-marisa-package-index.md)), that maps a package name
to a packed list of vulnerable version ranges.
Checks are exact for the queried version, and a version published after the
build is still judged correctly. Why an FST and not a bloom filter is in
[`docs/adr/0001-fst-engine.md`](docs/adr/0001-fst-engine.md).
`mise run validate` checks the engine against the real OSV dump.

Memory needed to hold npm's complete vulnerable-range catalog, by
representation (reproduce with `mise run ram-compare`):

<!-- BENCH_TABLE_START -->
| Representation | Entries | HeapAlloc | HeapInuse | Serialized | Bytes/entry | Build (ms) | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `baseline` | — | 0.21 MB | 0.71 MB | — | — | 0 | go runtime overhead with the dataset on disk but nothing loaded (floor) |
| `fst_ranges` | 247460 ranges | 8.45 MB | 8.98 MB | 6.20 MB | 35.8 | 11062 | the engine: FST(pkg)→packed ranges blob + front-coded dicts; 216642 pkgs, 7963 versions, 219996 advisories |
| `slice_ranges` | 247460 ranges | 29.13 MB | 33.44 MB | — | 123.4 | 10650 | every vulnerable range in a flat []struct (full coverage, no lookup index) |
| `map_ranges` | 247460 ranges | 52.85 MB | 60.41 MB | — | 224.0 | 10907 | every vulnerable range in map[pkg][]struct (full coverage, naive Go map) |
| `rawjson` | 219997 records | 357.71 MB | 449.82 MB | 328.68 MB | 1705.0 | 9309 | every OSV record body in []byte — the full catalog held as-is (worst case) |
<!-- BENCH_TABLE_END -->

| If you want... | Read |
|---|---|
| How it works | [`docs/how-it-works.md`](docs/how-it-works.md) |
| Why it is built this way | [`docs/why.md`](docs/why.md) |
| The engine guide | [`docs/fst.md`](docs/fst.md) |
| Benchmarks, all 44 ecosystems | [`docs/benchmarks.md`](docs/benchmarks.md) |
| Running your own publisher | [`docs/deployment.md`](docs/deployment.md) |
| All design decisions | [`docs/adr/`](docs/adr/) |

## License

The fastvuln code is MIT licensed. See [LICENSE](LICENSE). OSV advisories
retain their upstream terms. Each machine downloads the Aikido feed from
Aikido's address. The data has been described as commercially licensed,
but no written licence is recorded. fastvuln treats it as non-redistributable.
Check Aikido's terms to see whether they allow your use. See
[advisory data and terms](apps/docs-web/content/sources.md#data-and-terms).
