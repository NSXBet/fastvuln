---
title: CI gate
description: Fail a pull request on a known vulnerability, a reported malicious package, or a missing answer.
group: Guides
order: 2
icon: workflow
---

# CI gate

A gate is one line: scan with the strict flags, and let any non-zero exit fail the job.

```sh
fastvuln scan --strict --sync .
```

| Flag | Why |
|---|---|
| `--strict` | an unknown verdict or a skipped entry (a range in `requirements.txt`, an ecosystem fastvuln does not support) exits `2` instead of `0` |
| `--sync` | download the database first when the job has none, or bring it up to date; a sync that fails leaves the scan to answer from what is installed, and a stale database then exits `2` |
| `--json` | keep the report as a build artifact; it follows the [JSON schema](reference.md#json-report) and says whether the scan synced |

The default `--max-age` of 2 hours already suits a gate: the publisher confirms the database every 10 minutes while it is healthy. Do not raise it to make a stale database pass.

## GitHub Actions

```yaml
jobs:
  fastvuln:
    runs-on: ubuntu-24.04
    env:
      FASTVULN_VERSION: <release tag> # one you reviewed, such as v1.2.3
    steps:
      # actions/checkout v4.4.0
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - name: Install fastvuln
        run: |
          base=https://raw.githubusercontent.com/NSXBet/fastvuln
          curl -fsSL "$base/$FASTVULN_VERSION/install.sh" | sh
          echo "$HOME/.local/bin" >> "$GITHUB_PATH"
      - name: Scan
        run: fastvuln scan --strict --sync --json . > fastvuln.json
      # actions/upload-artifact v4.6.2
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        if: always()
        with:
          name: fastvuln-report
          path: fastvuln.json
```

Run it on pull requests and on a schedule, and make the job a required status check: a gate nobody is required to pass protects nothing. Pin `FASTVULN_VERSION` to a release: the install script and the binary then both come from that tag, and the script checks the binary against the `checksums.txt` of the release.

Caching the database directory (`FASTVULN_CACHE_DIR`) saves the download; `--sync` still asks the stream when the cached copy is stale or its last poll is older than 10 minutes. Restore only caches this workflow wrote, run `fastvuln sync --verify` after the restore, and see the [security guide](security.md#6-pin-the-binary-the-hooks-run) for what that does and does not prove.

## Reading a failure

| Exit | Typical cause | Fix |
|---|---|---|
| `1` | a dependency matches an advisory or a malware report | upgrade it; the report names the advisory ids and aliases, and `https://osv.dev/vulnerability/<id>` gives the fixed versions |
| `2`, database `stale` | the sync failed, or the publisher stopped | read `sync.error` or `database.last_error` in the report; do not raise `--max-age` to make it pass |
| `2`, reason `no_database` | the database has no shard for an ecosystem in your lockfiles | sync a stream that publishes it |
| `2`, `skipped` entries | under `--strict`, a range instead of a pin, or a lockfile that did not parse | pin the dependency, fix the lockfile |

Run the same gate on a schedule, not only on pull requests: a dependency that was clean yesterday can match an advisory published today.
