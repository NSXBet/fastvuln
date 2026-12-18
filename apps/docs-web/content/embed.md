---
title: Embed it
description: The Go SDK, the TypeScript client, and a long-running service that refreshes itself.
group: How-to guides
order: 6
icon: blocks
---

# Embed it

The CLI is a thin shell over a Go SDK. A tool that wants the check built in imports the same packages, and gets the same report and the same exit code.

::: warning Gap
The Go API is v0 and can change before v1. The import path is `github.com/NSXBet/fastvuln/packages/fastvuln`, tagged `packages/fastvuln/vX.Y.Z`. While the repository is private, `go get` needs `GOPRIVATE=github.com/NSXBet/fastvuln` and git credentials, and `Sync` needs a token to read the database stream (below).
:::

## Go: check a project

```go
import (
    "context"
    "log"
    "os"
    "time"

    "github.com/NSXBet/fastvuln/packages/fastvuln"
    "github.com/NSXBet/fastvuln/packages/fastvuln/lockfile"
)

func main() {
    ctx := context.Background()
    // The local database: Options.CacheDir, else $FASTVULN_CACHE_DIR,
    // else the user cache directory + /fastvuln.
    db, err := fastvuln.Open(fastvuln.Options{})
    if err != nil {
        panic(err)
    }
    // At most one conditional request an hour (a zero MinInterval asks
    // every time). A failure keeps the old database; MaxAge below decides
    // whether it is still good enough.
    sync := fastvuln.SyncOptions{MinInterval: time.Hour}
    if _, err := db.Sync(ctx, sync); err != nil {
        log.Printf("fastvuln sync: %v", err)
    }

    found, err := lockfile.Extract(ctx, ".")
    if err != nil {
        panic(err)
    }
    // MaxAge is 2 hours unless the options set it.
    opts := fastvuln.CheckOptions{Strict: true}
    report, err := db.Check(ctx, found.Queries(), opts)
    if err != nil {
        panic(err)
    }
    if len(found.Queries()) == 0 && len(found.Skipped) == 0 {
        log.Print("fastvuln: no lockfile found")
        os.Exit(2) // no answer, as the CLI
    }
    report.Skipped = found.Skipped // an unreadable lockfile is exit 2
    os.Exit(report.ExitCode())     // 0 clean, 1 findings, 2 no answer
}
```

While the stream is private, `Sync` reads it with credentials only through `Store`: an `oci.Backend` with `Username` and `Password` set to a GitHub token that has `read:packages` (any username). Without them the sync fails with 401 and the database stays as it was.

Three things are easy to drop, and all matter. Refuse a tree with no lockfile, or an empty scan looks clean. Copy `found.Skipped` into the report, or an unreadable lockfile looks clean. Decide with `ExitCode()`, which already treats a stale database and a missing ecosystem as no answer.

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
// While the stream is private: a token with read:packages.
be.Username, be.Password = "fastvuln", os.Getenv("GITHUB_TOKEN")
engine, err := vulndb.Open(ctx, vulndb.Config{
    Ecosystems:      []string{"npm", "PyPI", "Go"},
    RefreshInterval: time.Minute,
}, &stream.Source{Store: oci.New(be)})
```

- `engine.Check(ecosystem, name, version)` is an in-memory lookup, under a microsecond in the benchmarks. Treat `VerdictUnknown` as a failed lookup, never as clean.
- A refresh that fails, or a bundle that does not verify, leaves the last good snapshot serving. With `info, ok := engine.Snapshot()`, alert on `now - info.VerifiedAt` (the publisher stopped) and on `now - info.CheckedAt` (this process cannot reach the stream).
- `vulndb.Open` fails when no bundle exists yet. Do not treat that as clean.
- S3 streams use `stream/s3` here; the CLI reads OCI streams only.
- Anonymous pulls from GHCR are rate limited, and a fleet behind one NAT shares the limit. Poll every few minutes rather than every minute, or give the service registry credentials or an S3 stream.
- `defer engine.Close()` when the service stops.

## TypeScript

::: warning Not on npm yet
`fastvuln-client` is not published to npm yet; use it from the repository's `packages/client`.
:::

`fastvuln-client` drives the CLI with typed results. Its default runner uses `Bun.spawn`; elsewhere, such as Node, pass your own `runner`. It does not read `FASTVULN_BIN`: pass `new Client({ bin })` with an absolute path.

```ts
import { Client, exitCode, requireDatabase } from "fastvuln-client";

const fastvuln = new Client({
  bin: "/usr/local/bin/fastvuln",
  timeoutMs: 30_000,
});
// Syncs first when the database is due.
const report = await fastvuln.scan(".", { strict: true, sync: true });
// Throws when there is no answer to give.
requireDatabase(report, { failOnStale: true });
if (exitCode(report) !== 0) process.exit(exitCode(report));
```

`check` and `scan` resolve with the report whatever it says, except when the CLI gives no report at all (a tree with no lockfile): then they throw a `CommandError` with the exit code. A failed sync is not such a case: the report carries it in `report.sync.error` and the check answers from the installed database; only `client.sync()` throws on a failed sync. Deciding is up to the caller: call `exitCode` or `requireDatabase`.
