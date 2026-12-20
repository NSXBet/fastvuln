---
title: CLI reference
description: Commands, flags, environment variables, exit codes and the JSON report.
group: Reference
order: 1
icon: square-terminal
---

# CLI reference

Flags go before the arguments: `fastvuln scan --strict .`, not `fastvuln scan . --strict`.

## Commands

| Command | What it does |
|---|---|
| `fastvuln sync` | download or refresh the local database from a stream, or build it from OSV |
| `fastvuln check <ecosystem> <package> <version>` | check one version |
| `fastvuln check --stdin` | check a JSON array of `{"ecosystem","name","version"}` |
| `fastvuln check --serve` | answer one JSON array of queries per input line with one report per output line, until end of input; the first line, before any input, is the report of zero queries (what the pnpm hook runs) |
| `fastvuln scan [dir or lockfile]` | check every lockfile under a directory, or one lockfile |
| `fastvuln policy list\|check` | list active and expired [exceptions](install-hooks.md#exceptions) or validate the policy files |
| `fastvuln status` | health, data age, last sync and last error class for OSV and Aikido ([Sources](sources.md)) |
| `fastvuln stats` | current source health and a summary of past syncs and checks from the [metrics log](freshness.md#metrics), with the time per phase |
| `fastvuln trace` | the phases of the last commands in the [metrics log](freshness.md#reading-it) |
| `fastvuln service install\|uninstall\|print` | the [background sync](freshness.md#sync-in-the-background): a systemd user timer or a launchd agent |
| `fastvuln hook install\|uninstall\|print pnpm\|poetry\|composer` | a package manager's [install hook](install-hooks.md) |
| `fastvuln shims install\|uninstall\|print [--dir DIR]` | a directory of package manager [shims](install-hooks.md#shims-instead-of-aliases) to put on `PATH`, or in [mise.toml](mise.md) |
| `fastvuln npm\|pip\|uv <args>` | run the package manager after [checking what it installs](install-hooks.md#npm-uv-and-pip) |
| `fastvuln npx\|uvx <args>` | check the package runner’s selected versions before executing its binary. The install proxy is optional |
| `fastvuln pnpm\|yarn\|bun\|poetry <args>` | run the tool behind the install proxy when enabled, otherwise run it unchanged |
| `fastvuln version` | print the version |

## Flags

| Flag | Commands | Default | Meaning |
|---|---|---|---|
| `--cache-dir` | all but `version`, `policy`, `hook` and `shims` | `$FASTVULN_CACHE_DIR`, else the user cache dir + `/fastvuln` | local database root |
| `--name` | all but `version`, `service`, `policy`, `hook` and `shims` | `osv` | local database name; one name holds one stream |
| `--max-age` | check, scan, status | `2h` | a database not confirmed current within this is stale: no finding exits `2` |
| `--strict` | check, scan | off | any unknown verdict or skipped entry exits `2` |
| `--json` | every command but the package manager wrappers | off | print the result as JSON on stdout: the report (`check`, `scan`), the database state (`sync`, `status`), the summary (`stats`), the log's lines (`trace`), or the command result (`policy`, `service`, `hook`, `shims`, `version`). Messages for people stay on stderr |
| `--schema-version` | check, scan | `1` | select the JSON report version. `2` implies `--json` and includes source coverage and exception details |
| `--policy FILE` | check, scan, policy | unset | load only this existing regular policy file instead of the project and machine defaults |
| `--no-project-policy` | check, scan, policy | off | skip project policy discovery while keeping machine policy unless `--policy` selects a file |
| `--sync` | check, scan | `$FASTVULN_SYNC` | sync first when due: no database, a stale one (at most once a minute), or a last poll older than `--sync-after` |
| `--sync-after` | check, scan | `10m` | with `--sync`: poll the stream when the last poll is older than this |
| `--sync-timeout` | check, scan | `20s` | with `--sync`: give up the sync and answer from the installed database |
| `--oci` | sync, check, scan, service | `$FASTVULN_OCI_REPO`, else `ghcr.io/nsxbet/fastvuln-bundle:current` | the OCI stream to sync from |
| `--trigger` | sync, check, scan | `$FASTVULN_TRIGGER`, else `cli` | who runs the command, mapped to a known trigger or `other` |
| `--min-interval` | sync | `1h` | skip the request when the last sync was more recent; `0` always asks |
| `--force` | sync | off | download every file again, even if unchanged |
| `--verify` | sync | off | rehash every local file against the manifest, then exit |
| `--from` | sync | none | `osv` builds the mandatory database locally from the public OSV dumps instead of downloading an OSV bundle |
| `--ecosystems` | sync | `npm,PyPI,Go,Packagist` | with `--from`: the ecosystems to build |
| `--since` | stats | `24h` | the window to summarise |
| `--events` | stats | off | print the log's lines (JSON lines), without error messages |
| `--last` | trace | `1` | how many of the most recent commands to print. At most 100 with `--otlp` |
| `--kind` | trace | all | only `check` (checks and scans) or `sync` |
| `--otlp` | trace | off | write OTLP trace JSON to stdout, without uploading. Incompatible with `--json` |
| `--interval` | service | `10m` | how often the background sync runs |
| `--force` | hook | off | pnpm: replace a global pnpmfile pnpm already loads |

## Environment

| Variable | Used by | Meaning |
|---|---|---|
| `FASTVULN_CACHE_DIR` | everything | local database root |
| `FASTVULN_SOURCES` | sync, checks, hooks | default `osv,aikido`. Set `osv` to disable Aikido. |
| `FASTVULN_OCI_REPO` | sync, `--sync`, hooks | the OCI stream to read |
| `FASTVULN_OCI_USERNAME`, `FASTVULN_OCI_PASSWORD` | sync | credentials for a private registry |
| `GH_TOKEN`, `GITHUB_TOKEN` | sync, `--sync`, hooks | when a ghcr.io stream refuses an anonymous pull and `FASTVULN_OCI_PASSWORD` is empty: the token to pull with, else `gh auth token` |
| `FASTVULN_SYNC` | check, scan: `1` turns `--sync` on; hooks: `0` turns it off | sync in front of a check |
| `FASTVULN_SYNC_TIMEOUT` | hooks | `--sync-timeout` (20s) |
| `FASTVULN_MAX_AGE` | hooks | `--max-age` for their checks (2h) |
| `FASTVULN_FATAL_SEVERITY` | hooks | `critical`, `high` (default), `medium`, `low` or `none`: vulnerabilities at or above it refuse the install |
| `FASTVULN_ALLOW_STALE` | install gates | `1` permits stale OSV data during installs only. It does not bypass missing OSV data or findings. |
| `FASTVULN_ALLOW_SOURCE_BUILD` | pip and uv wrappers and shims | `1`: allow [Python source builds](install-hooks.md#python-source-builds), with a warning before resolution |
| `FASTVULN_HOOK` | hooks | `0` skips the hook or wrapper pre-check, not an enabled install proxy |
| `FASTVULN_PROXY` | package manager wrappers | `1`: run the command behind the [install proxy](install-hooks.md#the-install-proxy). Off by default |
| `FASTVULN_PROXY_HOSTS` | install proxy | more registries as comma-separated `npm=host[:port]` or `pypi=host[:port]` entries |
| `FASTVULN_PROXY_DEBUG` | install proxy | `1`: print one line per request on stderr (the method, the URL without its query, and what was decided) |
| `FASTVULN_BIN` | Bun scanner, pnpm, Poetry and Composer hooks | the `fastvuln` binary to run (the client takes `new Client({ bin })`) |
| `FASTVULN_TIMEOUT_MS` | Bun scanner | stop a check after this many milliseconds (30000) |
| `FASTVULN_TRIGGER` | sync, check, scan | default for `--trigger` |
| `FASTVULN_NO_EVENTS` | everything | `1`: write nothing to the metrics log |
| `FASTVULN_LOG_DIR` | everything | the [metrics log](freshness.md#where-it-is)'s directory, in place of the user state directory |
| `FASTVULN_LOG_DAYS` | sync | how many days of the metrics log to keep (30) |
| `FASTVULN_TIMINGS` | check, scan, sync | `1`: print the phases of the command to stderr |
| `FASTVULN_TRACEPARENT` | metrics | reserved trace context from a direct fastvuln parent, removed from package-manager environments when metrics are enabled |

"Hooks" are the Bun scanner, the pnpm, Poetry and Composer hooks and the npm, uv and pip wrappers.

### Behind the install proxy

With `FASTVULN_PROXY=1` the wrapped command, and everything it starts, runs with these variables changed. The wrapper's own environment, and your shell's, are not.

| Variable | Set to |
|---|---|
| `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy` | the install proxy, with its secret |
| `npm_config_proxy`, `npm_config_https_proxy`, `YARN_HTTP_PROXY`, `YARN_HTTPS_PROXY`, `PIP_PROXY` | the same: these tools read their own setting before the environment |
| `NO_PROXY`, `no_proxy` | your list without entries that overlap an intercepted host and port; left unset when you had none |
| `npm_config_noproxy`, `npm_config_no_proxy` | the npm or pnpm bypass list without entries matching intercepted hostnames. The second spelling is set for pnpm only |
| `NODE_EXTRA_CA_CERTS` | a file with what it named before, then the proxy's authority |
| `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `PIP_CERT` | a file with what the variable named before, then the authority. A variable that was unset starts from the variable its tool falls back to, else from the system's root bundle |
| `npm_config_cafile`, `YARN_HTTPS_CA_FILE_PATH` | when the tool has a configured CA file, that file plus the proxy authority |
| `NODE_USE_ENV_PROXY` | `1`, so that `fetch` in Node uses the proxy |
| `FASTVULN_PROXY_ACTIVE` | the proxy's URL: a wrapper started inside the command sees it and starts no second proxy |

The files live in a private temporary directory. Yarn uses its own proxy variables and leaves the generic proxy variables and bypass lists unchanged for Git and other subprocesses. For Node-based tools and Bun, the proxy reads the runtime’s TLS roots when there is no explicit replacement. Poetry uses the bundle Requests reports. If the proxy cannot identify the roots, it refuses startup. It also refuses unsupported custom trust, such as an inline `ca` in `.npmrc`.

## Exit codes

| Exit | Meaning |
|---|---|
| `0` | clean: every query answered, nothing found. Without `--strict`, an unknown verdict other than `no_database` also counts as clean |
| `1` | an unsuppressed finding; wins over stale data and unknown queries |
| `2` | no answer: invalid policy, no database, a stale one, one without a queried ecosystem, an unreadable lockfile, or under `--strict` an unknown verdict or a skipped entry |

## Verdicts and reasons

| Verdict | Meaning |
|---|---|
| `vulnerable` | at least one unsuppressed advisory matches; `findings` lists them |
| `not_vulnerable` | the database holds the ecosystem and no unsuppressed advisory matches |
| `unknown` | no answer; `reason` says why |

| Reason | Meaning | Exit without `--strict` |
|---|---|---|
| `no_database` | the database lacks this ecosystem, or does not exist | `2` |
| `unsupported_ecosystem` | fastvuln cannot compare versions in this ecosystem | `0` |
| `unparseable_version` | the version is not valid in its ecosystem | `0` |
| `unevaluable_range` | an advisory range could not be evaluated for this version, such as a Composer branch (`dev-main`, `2.x-dev`) | `0` |

Supported ecosystems: npm, PyPI, Go, crates.io, Maven, NuGet, RubyGems, Packagist, Pub, Hex.

## JSON report

`--json` prints a report that follows [`check-output.v1.json`](https://github.com/NSXBet/fastvuln/blob/main/docs/schema/check-output.v1.json), a JSON Schema with `additionalProperties: false`. The shape:

```json
{
  "schema_version": 1,
  "database": {
    "status": "fresh", "source": "osv",
    "built_at": "2026-12-08T18:42:04Z",
    "verified_at": "2026-12-08T18:41:44Z",
    "checked_at": "2026-12-08T18:43:20Z",
    "age_seconds": 111, "max_age_seconds": 7200
  },
  "sync": { "outcome": "unchanged", "duration_ms": 38 },
  "results": [
    {
      "ecosystem": "npm", "name": "flatmap-stream", "version": "0.1.1",
      "verdict": "vulnerable",
      "findings": [
        { "ids": ["MAL-2025-20690"],
          "kind": "malware", "severity": "unknown" },
        { "ids": ["GHSA-mh6f-8j2x-4483"],
          "kind": "vuln", "severity": "critical" },
        { "ids": ["GHSA-9x64-5r7x-2q53"],
          "kind": "vuln", "severity": "critical" }
      ]
    }
  ],
  "summary": { "queries": 1, "vulnerable": 1, "malware": 1, "unknown": 0 },
  "strict": true
}
```

`database.checked_at` is this machine's clock (the last sync that reached the stream); after a failed sync, `failed_at` and `last_error` say so. `sync` is there when the check synced first (`--sync`): its `outcome` (`skipped`, `unchanged`, `verified`, `installed`) or its `error`, and how long it took.

`scan` adds `skipped`: what it found but could not check, such as `{ "source": "py/requirements.txt", "entry": "flask>=2.0", "reason": "not_pinned" }` or an `unreadable` lockfile with its error in `detail`.

The `database` and `sync` fields describe OSV. Aikido positives use the ID `AIKIDO-MALWARE` and stay separate from OSV findings, even for the same package and version. Feed health warnings go to stderr in both versions.

Both report versions apply [exceptions](install-hooks.md#exceptions) to the verdict and active findings. An Aikido malware exception must name the ecosystem, package, and exact version. Suppression notices go to stderr with both versions, outside the JSON contract.

Opt into [schema v2](https://github.com/NSXBet/fastvuln/blob/main/docs/schema/check-output.v2.json) with `--schema-version 2` for:

- `source` on every active and suppressed finding.
- `sources` with each source's status, snapshot age when known, whether it
  answered at least one query before exceptions, and `coverage_reduced`.
  Stale and failed feeds can still answer from a verified snapshot. A
  missing or disabled feed also counts as reduced coverage, without
  changing the OSV gate.
- `suppressed` (query, finding and exception), `summary.suppressed` (number
  of suppressed advisories), and `expired_policy` (expired exceptions).
  Empty lists and a zero suppressed count are omitted.

The TypeScript client's `check` and `scan` accept `{ schemaVersion: 2 }`.
Use `FASTVULN_SCHEMA_VERSION=2` to opt the Bun scanner into v2. Both
default to v1, as do the install hook protocols. The client rejects
unknown schema versions.
