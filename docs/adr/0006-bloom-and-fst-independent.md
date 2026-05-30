# ADR-0006: Bloom and FST are independent engines, not layered

**Status:** Accepted

## Context

Both engines exist (see [ADR-0001](0001-two-engines.md)). A natural-looking
design would chain them *inside* the FST engine as a built-in prefilter:

```
query → bloom.Test() ──miss──→ false
                   └─hit──→ FST.Get() → ranges → semver eval
```

The intuition is that the bloom rejects most "this pkg isn't in OSV at all"
queries cheaply, and only suspected hits walk the FST.

## Decision

**The FST engine does not embed a bloom prefilter.** It walks the FST directly
on every query. The bloom remains a *separate, standalone engine* that a caller
may optionally place in front of any check — including the FST — by its own
choice, not as a hidden layer baked into the FST.

## Why no internal prefilter

At our dataset size:

- Vellum FST walk for a **negative** answer (pkg not in FST): ~20 ns. The FST's
  transitions short-circuit as soon as a byte doesn't match.
- `bloom.Test` end-to-end including the cache-miss cost on a `map[shard]→bitset`:
  comparable, sometimes worse.
- A bloom baked into the FST engine adds ~0.6 MB per shard and a second code
  path to every query, for no measurable latency win.

So an *internal* prefilter buys no latency and costs RAM. One structure (FST),
one mmap, one code path — easier to maintain and reason about.

## Why keep them composable, not fused

Keeping the bloom as its own engine (rather than deleting it) means a caller who
*does* want a cheap negative cache — e.g. in front of a remote scanner, or in
front of the FST when most queries are for clean names — can add one with ~0.4 MB
and ~20 ns per probe. That is a deployment choice the caller makes explicitly,
with its own snapshot and refresh, not something the FST imposes.

## Alternatives considered

- **FST + per-shard tiny bloom (~0.1 MB) baked in**: still no measurable
  speedup; rejected as an internal layer.
- **Bloom in front of a slower dictionary** (e.g. front-coded blob): would help,
  but we already chose vellum precisely because the lookup is fast.

## Consequences

- One less moving piece *inside* the FST engine; the two engines stay decoupled
  and independently deployable.
- Callers compose them at the application layer when it pays off, instead of
  paying for a prefilter that doesn't.
