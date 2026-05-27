# fastvuln

> Fast negative lookup for package vulnerabilities. Answers
> **"is this package definitely free of known vulnerabilities?"** in nanoseconds,
> using a sharded probabilistic filter built from the public
> [OSV.dev](https://osv.dev/data) dump.

Status: **v1 in progress**. See [IDEA.md](./IDEA.md) for the design and
[PLAN.md](./PLAN.md) for the phased implementation.

---

## Why

Every supply-chain tool — registry proxies, CI gates, IDE plugins, scanners — does the
same dance: cache lookup → miss → OSV/GHSA API → parse → filter. The boring truth is
that **90–99% of packages have no known vulnerability**, so the entire round-trip is
wasted on negative answers.

`fastvuln` collapses that hot path to a single in-memory probabilistic check:

- `false` → package is **definitely** clean (in the loaded shard). Done. No network. No DB.
- `true`  → package **may** be vulnerable. Fall through to the real scanner.
- `ErrShardNotLoaded` → operator opted out of that data slice; caller decides.

Zero false negatives, configurable false-positive rate, **per-ecosystem RAM**: a tool
that only ships npm data pays ~30 KB for npm and nothing for the other 47 ecosystems.

---

## Goals

- Idiomatic Go API, **zero allocations** on the hot path (verified in CI, < 30 ns/op on M-class)
- Works offline after first refresh (snapshot persisted to disk)
- Background refresh with atomic hot-swap (no torn reads)
- **YAML config + hot reload** (fsnotify + SIGHUP) — no pod restart on shard changes
- **Per-shard loading**: explicitly opt into ecosystems you care about
- Pluggable sources (OSV HTTP, static fixtures, write your own)
- Testable: data sources are injectable; CI runs without internet

## Non-goals

- Not a replacement for a real scanner — this is the **pre-filter** in front of one
- No severity, no advisory metadata, no version-range resolution
- No mutable state — read-mostly, snapshot-only persistence

---

## Quick start

```go
src := &fastvuln.OSVHTTPSource{} // defaults to https://storage.googleapis.com/osv-vulnerabilities

mgr, err := fastvuln.New(ctx, fastvuln.Config{
    Sources: []fastvuln.Source{src},
    Build: fastvuln.BuildConfig{
        Shards:            []string{"npm", "PyPI"}, // partial dataset: pay only for these
        FalsePositiveRate: 0.001,
    },
    RefreshInterval: 6 * time.Hour,
    SnapshotPath:    "/var/cache/fastvuln/snapshot.bin",
})
if err != nil { return err }
defer mgr.Close()

// Hot path — one function call, zero allocation:
if got, err := mgr.Filter().MayContain("npm", "lodash"); err == nil && !got {
    return AllowFast() // 99% of calls return here
}
```

## Dev loop

```bash
mise install
make bootstrap
make ci          # lint + race tests
make e2e         # spins the binary + a mock OSV server
make bench       # benchmark hot path
make ram-proof   # JSON report of RAM footprint
```

See [CONTRIBUTING.md](./CONTRIBUTING.md).

## Inspiration

- [google/osv.dev](https://github.com/google/osv.dev) — the data source

## License

Apache-2.0. See [LICENSE](./LICENSE).
