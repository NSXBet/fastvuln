# fastvuln

> Fast negative lookup for package vulnerabilities. Answers
> **"is this package definitely free of known vulnerabilities?"** in nanoseconds,
> using a probabilistic filter built from the public [OSV.dev](https://osv.dev/data) dump.

Status: **draft / pre-v0.1**. See [IDEA.md](./IDEA.md) for the design.

---

## Why

Every supply-chain tool — registry proxies, CI gates, IDE plugins, scanners — does the same
dance: cache lookup → miss → OSV/GHSA API → parse → filter. The boring truth is that
**90–99% of packages have no known vulnerability**, so the entire round-trip is wasted on
negative answers.

`fastvuln` collapses that hot path to a single in-memory probabilistic check:

- `false` → package is **definitely** clean (in the snapshot). Done. No network. No DB.
- `true`  → package **may** be vulnerable. Fall through to the real scanner.

The filter is built once, refreshed in the background, and persisted to disk for
warm restarts. Zero false negatives, configurable false-positive rate, ~260 KB of RAM
for the full OSV dataset at `p=0.001`.

---

## Goals

- Idiomatic Go API, zero allocations on the hot path
- Works offline after first refresh (snapshot persisted to disk)
- Background refresh with atomic hot-swap (no torn reads)
- Covers OSV ecosystems: npm, PyPI, Go, Maven, NuGet, RubyGems, crates.io, Packagist, Hex, Pub
- Pluggable observability (Prometheus adapter shipped separately)
- Testable: data source is injectable; CI runs without internet

## Non-goals

- Not a replacement for a real scanner — this is the **pre-filter** in front of one
- No severity, no advisory metadata, no version-range resolution (see IDEA.md §3)
- No mutable state — read-mostly, snapshot-only persistence

---

## Quick sketch

```go
mgr, err := fastvuln.New(ctx, fastvuln.Config{
    Ecosystems:        []string{"npm", "PyPI", "Go"},
    FalsePositiveRate: 0.001,
    RefreshInterval:   6 * time.Hour,
    SnapshotPath:      "/var/cache/fastvuln/snapshot.bin",
})
if err != nil { return err }
defer mgr.Close()

// Hot path — one function call, no allocation:
if !mgr.Filter().MayBeVulnerable("npm", "lodash") {
    return AllowFast() // 99% of calls return here
}

// Slow path — actual OSV lookup:
report, err := osv.Scan(ctx, "npm", "lodash", "4.17.20")
```

See [IDEA.md](./IDEA.md) for the full design, sizing tables, and open questions.

## Inspiration

- [google/osv.dev](https://github.com/google/osv.dev) — the data source
