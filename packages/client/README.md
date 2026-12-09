# fastvuln-client

Typed TypeScript client for the [fastvuln](../../README.md) CLI: check
package versions and lockfiles against the local vulnerability and malware
database, offline, and keep it synced. It runs the `fastvuln` binary and
reads its JSON report ([schema v1](../../docs/schema/check-output.v1.json)),
so it works in Bun and in any tool that can spawn a process.

```ts
import { Client, ExitCode, exitCode, requireDatabase } from "fastvuln-client";

const fastvuln = new Client(); // `fastvuln` on PATH; { bin, cacheDir, name } to change
await fastvuln.sync(); // at most one network round trip an hour

const report = await fastvuln.check(
  [
    { ecosystem: "npm", name: "lodash", version: "4.17.20" },
    { ecosystem: "PyPI", name: "django", version: "4.2.0" },
  ],
  { sync: true }, // sync first when due: no database, a stale one (2h), or a last poll older than 10 minutes
);
requireDatabase(report); // DatabaseMissingError: no database, or none for PyPI; { failOnStale: true } also DatabaseStaleError
for (const r of report.results) {
  for (const f of r.findings ?? []) console.log(r.name, r.version, f.kind, f.severity, f.ids.join(", "));
}
process.exitCode = exitCode(report); // ExitCode.Clean, Findings or NoAnswer

const tree = await fastvuln.scan("."); // every lockfile under a directory
```

## What it throws

Every error extends `FastvulnError`.

| Error | When |
|---|---|
| `BinaryNotFoundError` | the binary cannot start |
| `CommandError` | fastvuln exited without a report (bad input, sync failure); has `exitCode` and `stderr` |
| `UnsupportedOutputError` | the report is from a newer schema, or not a report |
| `DatabaseMissingError`, `DatabaseStaleError` | from `requireDatabase`: no database, one without a queried ecosystem (`ecosystems` names them), or (with `failOnStale`) a stale one |

`check` and `scan` resolve with the report whatever it finds: vulnerable
packages, unknown verdicts and a stale or missing database are all in the
report, for the caller to decide.

Go programs import the [Go SDK](../../README.md#quick-start) instead.
