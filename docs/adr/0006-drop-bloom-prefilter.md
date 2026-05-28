# ADR-0006: Drop the bloom prefilter

**Status:** Accepted

## Context

A natural-looking design is:

```
query → bloom.Test() ──miss──→ false
                   └─hit──→ FST.Get() → ranges → semver eval
```

The intuition is that the bloom rejects most "this pkg isn't in OSV at all"
queries cheaply, and only suspected hits walk the FST.

## Decision

**Skip the bloom**. Walk the FST directly on every query.

## Why

At our dataset size:

- Vellum FST walk for a **negative** answer (pkg not in FST): ~20 ns. The
  FST's transitions short-circuit as soon as a byte doesn't match.
- `bloom.Test` end-to-end including the cache-miss cost on a `map[shard]→bitset`:
  comparable, sometimes worse.
- The bloom adds 0.6 MB per shard (the existing `filter/` footprint).

So the prefilter buys no latency and costs RAM. One structure (FST), one
mmap, one code path — easier to maintain, easier to reason about.

## Alternatives considered

- **FST + per-shard tiny bloom (~0.1 MB)**: still no measurable speedup.
- **Bloom in front of a slower dictionary** (e.g., front-coded blob): would
  help, but we already chose vellum precisely because the lookup is fast.

## Consequences

- One less moving piece in the engine.
- The legacy bloom engine in `filter/` is unaffected; it remains the
  name-only product for callers who don't need the version check.
