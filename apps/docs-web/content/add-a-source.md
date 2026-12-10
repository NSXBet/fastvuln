---
title: How to add a source
description: Implement and test a local feed against the Go SDK source contract.
group: How-to guides
order: 9
icon: file-code
---

# How to add a source

Use `datasource.Feed` for a single resource that the Go SDK fetches and
builds locally. The interface is in
`packages/fastvuln/datasource/datasource.go`.

## Implement the feed

| Method | What it does |
|---|---|
| `Source()` | Return a stable `Name`, a `Terms` note, and the `Redistributable` flag. The name is the database directory name under the cache root. `osv` and `aikido` are reserved, regardless of case. |
| `ResourceURL()` | Return the exact resource URL. A validator belongs to that URL, not to the whole host or feed. |
| `Fetch(ctx, previousValidator)` | Use the previous validator when supplied. Return a readable body and its new validator on a change. Return `NotModified: true` with no body for a valid conditional hit. Let sync bound and close the body. |
| `Records(body, yield)` | Decode the complete feed. Yield each record in turn and stop on the first error from `yield`. |

A `Record` needs an ecosystem, a package name, an advisory ID, and a kind
(`vulndb.KindVuln` or `vulndb.KindMalware`). Set exactly one of `Version`,
`AllVersions`, and `Range`. Use the ecosystem's version syntax. `Range`
includes `Introduced` and excludes `End` unless `EndInclusive` is set.
Empty bounds are unbounded. `"0"` is also an unbounded start.

`datasource.HTTPResource`, in `packages/fastvuln/datasource/http.go`, provides
conditional HTTP with ETags. It refuses cross-origin redirects and does not
forward the validator on same-origin redirects.

Open the database with the feed's name and call `DB.SyncSource` in
`packages/fastvuln/source_sync.go`. Change `DecoderRevision` when the same
body would decode differently. The SDK normalizes names, validates records,
and installs one shard per ecosystem without changing the FST engine.

```go
db, err := fastvuln.Open(fastvuln.Options{Name: feed.Source().Name})
if err != nil {
    return err
}
_, err = db.SyncSource(ctx, feed, fastvuln.SourceSyncOptions{
    DecoderRevision: "1",
})
return err
```

## Keep local-only data out of the publisher

Set `Redistributable` to false unless the terms allow redistribution.
`DB.SyncSource` reads the source name but does not use the flag or terms
to decide if a local sync is allowed. Aikido is marked non-redistributable
in `packages/fastvuln/aikido.go`.

`Store.Publish` in `packages/fastvuln/stream/stream.go` only accepts the
redistributable OSV source name with an OSV build marker on every shard.
Local feed builds do not set that marker. This prevents accidental
redistribution, even with `--force`. Setting a new feed's flag to true
does not add it to the publisher. The markers identify the build path,
not proof of where the input came from.

## Wire it up if the CLI will ship it

An SDK caller can sync and check a feed using its own database. The CLI
does not discover feeds. Aikido uses `DB.SyncAikido`, a separate adapter
that installs two resources as one snapshot. It does not implement
`datasource.Feed`.

For a new CLI source, extend selection and cache slots in
`apps/cli/cmd/fastvuln/sources.go`. Wire it into manual and inline refresh
(`sync.go` and `refresh.go` in the same directory) and service configuration
(`service.go`) as needed. The combined checker and v2 source health in
`packages/fastvuln/check.go` and `packages/fastvuln/report_sources.go` handle
OSV and Aikido explicitly. Update those paths along with source status and
stats in `apps/cli/cmd/fastvuln/source_status.go` and `metrics.go`. Cover
finding attribution and any source-specific exception rules in tests.

## Checklist

- Implement the adapter and record decoder. Document the source name,
  upstream terms, and redistribution policy.
- Add a small synthetic fixture in the upstream format. See
  `packages/fastvuln/testdata/source-feed.json` and its loopback server in
  `packages/fastvuln/source_sync_test.go`. It covers exact versions, all
  versions, and ranges. Test only the forms the new feed supports.
- Test an initial fetch, a conditional hit, a changed body, and a rejected
  refresh that preserves the last good data. Assert that an actual lookup
  matches a fixture advisory and leaves a clean version clear.
- For a CLI source, add synthetic responses to the loopback server in
  `e2e/server.ts` and assertions in `e2e/run.ts`. Give it a test-only URL
  and loopback transport, as in `apps/cli/cmd/fastvuln/sources_e2e.go`.
  Exercise source-only and overlapping findings, optional failure,
  opt-out, and v2 attribution. Do not use the real upstream feed in tests.
- For a shipped source, add a row to [Sources](sources.md) and document
  its origin, terms, freshness rules, and how to turn it off if optional.
