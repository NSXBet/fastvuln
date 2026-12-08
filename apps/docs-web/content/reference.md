---
title: Reference
description: Commands, flags, environment variables, exit codes and the JSON report.
group: Reference
order: 1
---

# Reference

Flags go before the arguments: `fastvuln scan --strict .`, not `fastvuln scan . --strict`.

## Commands

| Command | What it does |
|---|---|
| `fastvuln sync` | download or refresh the local database from a stream, or build it from OSV |
| `fastvuln check <ecosystem> <package> <version>` | check one version |
| `fastvuln check --stdin` | check a JSON array of `{"ecosystem","name","version"}` |
| `fastvuln scan [dir or lockfile]` | check every lockfile under a directory, or one lockfile |
| `fastvuln version` | print the version |

## Flags

| Flag | Commands | Default | Meaning |
|---|---|---|---|
| `--cache-dir` | all | `$FASTVULN_CACHE_DIR`, else the user cache dir + `/fastvuln` | local database root |
| `--name` | all | `osv` | local database name; one name holds one stream |
| `--max-age` | check, scan | `48h` | a database not confirmed current within this is stale: no finding exits `2` |
| `--strict` | check, scan | off | any unknown verdict or skipped entry exits `2` |
| `--json` | all | off | print the report (or the database state) as JSON |
| `--oci` | sync | `$FASTVULN_OCI_REPO`, else the public stream | the OCI stream to sync from |
| `--min-interval` | sync | `1h` | skip the request when the last sync was more recent; `0` always asks |
| `--force` | sync | off | download even if unchanged |
| `--verify` | sync | off | rehash every local file against the manifest, then exit |
| `--from-osv` | sync | off | build the database from the public OSV dumps instead of a stream |
| `--ecosystems` | sync | `npm,PyPI,Go` | with `--from-osv`: the ecosystems to build |

## Environment

| Variable | Used by | Meaning |
|---|---|---|
| `FASTVULN_CACHE_DIR` | CLI, client, scanner | local database root |
| `FASTVULN_OCI_REPO` | `sync` | the OCI stream to read |
| `FASTVULN_OCI_USERNAME`, `FASTVULN_OCI_PASSWORD` | `sync` | credentials for a private registry |
| `FASTVULN_BIN` | scanner | the `fastvuln` binary to run (the client takes `new Client({ bin })`) |
| `FASTVULN_MAX_AGE` | scanner | `--max-age` for its checks |
| `FASTVULN_FATAL_SEVERITY` | scanner | `critical`, `high`, `medium` or `low`: vulnerabilities at or above it cancel the install |
| `FASTVULN_FAIL_ON_STALE` | scanner | `1` stops the install on a stale database |
| `FASTVULN_TIMEOUT_MS` | scanner | stop a check after this many milliseconds (30000) |

## Exit codes

| Exit | Meaning |
|---|---|
| `0` | clean: every query answered, nothing found. Without `--strict`, an unknown verdict other than `no_database` also counts as clean |
| `1` | a vulnerable or malicious package; wins over everything, even a stale database |
| `2` | no answer: no database, a stale one, one without a queried ecosystem, an unreadable lockfile, or under `--strict` an unknown verdict or a skipped entry |

## Verdicts and reasons

| Verdict | Meaning |
|---|---|
| `vulnerable` | at least one advisory matches; `findings` lists them |
| `not_vulnerable` | the database holds the ecosystem and no advisory range matches; a name OSV has never seen is `not_vulnerable` too |
| `unknown` | no answer; `reason` says why |

| Reason | Meaning | Exit without `--strict` |
|---|---|---|
| `no_database` | the database lacks this ecosystem, or does not exist | `2` |
| `unsupported_ecosystem` | fastvuln cannot compare versions in this ecosystem | `0` |
| `unparseable_version` | the version is not valid in its ecosystem | `0` |
| `unevaluable_range` | an advisory range could not be evaluated for this version | `0` |

Supported ecosystems: npm, PyPI, Go, crates.io, Maven, NuGet, RubyGems, Packagist, Pub, Hex.

## JSON report

`--json` prints a report that follows [`check-output.v1.json`](https://github.com/NSXBet/fastvuln/blob/main/docs/schema/check-output.v1.json), a JSON Schema with `additionalProperties: false`. The shape:

```json
{
  "schema_version": 1,
  "database": {
    "status": "fresh", "source": "osv",
    "built_at": "2026-12-08T18:42:04Z", "verified_at": "2026-12-08T18:41:44Z",
    "age_seconds": 111, "max_age_seconds": 14400
  },
  "results": [
    {
      "ecosystem": "npm", "name": "flatmap-stream", "version": "0.1.1", "verdict": "vulnerable",
      "findings": [
        { "ids": ["MAL-2025-20690"], "kind": "malware", "severity": "unknown" },
        { "ids": ["GHSA-mh6f-8j2x-4483"], "kind": "vuln", "severity": "critical" },
        { "ids": ["GHSA-9x64-5r7x-2q53"], "kind": "vuln", "severity": "critical" }
      ]
    }
  ],
  "summary": { "queries": 1, "vulnerable": 1, "malware": 1, "unknown": 0 },
  "strict": true
}
```

`scan` adds `skipped`: what it found but could not check, such as `{ "source": "py/requirements.txt", "entry": "flask>=2.0", "reason": "not_pinned" }` or an `unreadable` lockfile with its error in `detail`.

A report from a newer schema version is refused by `fastvuln-client` rather than misread.
