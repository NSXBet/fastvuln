---
title: Embed it
description: The Go SDK, the TypeScript client, and a long-running service that refreshes itself.
group: Guides
order: 4
---

# Embed it

The CLI is a thin shell over a Go SDK. A tool that wants the check built in imports the same packages, and gets the same report and the same exit code.

> **Gap:** the Go API is v0 until the first tag. The import path is `github.com/NSXBet/fastvuln/packages/fastvuln`.

## Go: check a project

```go
import (
    "context"
    "os"
    "time"

    "github.com/NSXBet/fastvuln/packages/fastvuln"
    "github.com/NSXBet/fastvuln/packages/fastvuln/lockfile"
)

func main() {
    ctx := context.Background()
    db, err := fastvuln.Open(fastvuln.Options{}) // ~/.cache/fastvuln, or Options.CacheDir
    if err != nil {
        panic(err)
    }
    // At most one conditional request an hour; a failure keeps the old database.
    _, _ = db.Sync(ctx, fastvuln.SyncOptions{})

    found, err := lockfile.Extract(ctx, ".")
    if err != nil {
        panic(err)
    }
    report, err := db.Check(ctx, found.Queries(), fastvuln.CheckOptions{Strict: true, MaxAge: 4 * time.Hour})
    if err != nil {
        panic(err)
    }
    report.Skipped = found.Skipped // an unreadable lockfile is exit 2
    os.Exit(report.ExitCode())     // 0 clean, 1 findings, 2 no answer
}
```

Two lines are easy to drop, and both matter. Copy `found.Skipped` into the report, or an unreadable lockfile looks clean. Decide with `ExitCode()`, which already treats a stale database and a missing ecosystem as no answer.

| Package | Use it for |
|---|---|
| `fastvuln` | sync a local database, check batches, the report and its exit code |
| `lockfile` | the lockfiles of a source tree as queries |
| `vulndb` | the engine alone, for a long-running service |
| `localdb` | the on-disk database `Sync` maintains |
| `stream`, `stream/oci`, `stream/s3` | publish and fetch bundle streams |

## Go: a long-running service

A service keeps the engine in memory and refreshes it in the background:

```go
be, err := oci.Parse("ghcr.io/nsxbet/fastvuln-bundle:current")
if err != nil {
    return err
}
engine, err := vulndb.Open(ctx, vulndb.Config{
    Ecosystems:      []string{"npm", "PyPI", "Go"},
    RefreshInterval: time.Minute,
}, &stream.Source{Store: oci.New(be)})
```

- `engine.Check(ecosystem, name, version)` is an in-memory lookup, under a microsecond in the benchmarks. Treat `VerdictUnknown` as a failed lookup, never as clean.
- A refresh that fails, or a bundle that does not verify, leaves the last good snapshot serving. Alert on `now - Snapshot().VerifiedAt` (the publisher stopped) and on `now - Snapshot().CheckedAt` (this process cannot reach the stream).
- `vulndb.Open` fails when no bundle exists yet. Do not treat that as clean.
- S3 streams use `stream/s3` here; the CLI reads OCI streams only.

## TypeScript

`fastvuln-client` drives the CLI with typed results. It runs in Bun and in anything that can spawn a process.

```ts
import { Client, exitCode, requireDatabase } from "fastvuln-client";

const fastvuln = new Client({ timeoutMs: 30_000 });
await fastvuln.sync();
const report = await fastvuln.scan(".", { strict: true, maxAge: "4h" });
requireDatabase(report, { failOnStale: true }); // throws when there is no answer to give
if (exitCode(report) !== 0) process.exit(exitCode(report));
```

`check` and `scan` resolve with the report whatever it says. Deciding is up to the caller: call `exitCode` or `requireDatabase`.

> **Gap:** `fastvuln-client` is not on npm until the first release.
