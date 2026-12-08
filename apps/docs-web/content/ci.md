---
title: CI gate
description: Fail a pull request on a known vulnerability, a reported malicious package, or a missing answer.
group: Guides
order: 2
---

# CI gate

A gate is three lines: sync, scan with the strict flags, and let any non-zero exit fail the job.

```sh
fastvuln sync
fastvuln scan --strict --max-age 4h .
```

| Flag | Why |
|---|---|
| `--strict` | an unknown verdict or a skipped entry (a range in `requirements.txt`, an ecosystem fastvuln does not support) exits `2` instead of `0` |
| `--max-age 4h` | the default 48 hours suits laptops; a gate wants a database the publisher confirmed recently. `verified_at` moves about once an hour, so leave a few hours of slack |
| `--json` | keep the report as a build artifact; it follows the [JSON schema](reference.md#json-report) |

## GitHub Actions

```yaml
jobs:
  fastvuln:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.25"
      - name: Install fastvuln
        run: go build -o "$RUNNER_TEMP/fastvuln" ./apps/cli/cmd/fastvuln
        working-directory: fastvuln-src   # a checkout of the fastvuln repository
      - name: Sync the database
        run: |
          "$RUNNER_TEMP/fastvuln" sync
      - name: Scan
        run: |
          "$RUNNER_TEMP/fastvuln" scan --strict --max-age 4h --json . > fastvuln.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: fastvuln-report
          path: fastvuln.json
```

Cache the database directory between runs if you like (`FASTVULN_CACHE_DIR`); `sync` only downloads when the bundle changed.

## Reading a failure

| Exit | Typical cause | Fix |
|---|---|---|
| `1` | a dependency matches an advisory or a malware report | upgrade it; the report names the advisory ids and the fixed range |
| `2`, database `stale` | the sync failed, or the publisher stopped | look at `fastvuln sync --json` (`last_error`); do not raise `--max-age` to make it pass |
| `2`, reason `no_database` | the database has no shard for an ecosystem in your lockfiles | sync a stream that publishes it |
| `2`, `skipped` entries | under `--strict`, a range instead of a pin, or a lockfile that did not parse | pin the dependency, fix the lockfile |

Run the same gate on a schedule, not only on pull requests: a dependency that was clean yesterday can match an advisory published today.
