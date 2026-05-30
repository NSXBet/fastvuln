# Documentation

Three entry points, by intent:

| If you want to know… | Read |
|---|---|
| **What it does** + quick start (both engines) | [`/README.md`](../README.md) |
| **The FST engine** (range-aware, version-precise) | [`fst.md`](fst.md) |
| **The bloom engine** (name-only, tiny) | [`bloom.md`](bloom.md) |
| **How it works** (FST mechanics, no rationale) | [`how-it-works.md`](how-it-works.md) |
| **Why it's built this way** (high-level) | [`why.md`](why.md) |
| **Benchmarks** (numbers + methodology) | [`benchmarks.md`](benchmarks.md) |
| **Deployment** (orc + snapshot store + pods) | [`deployment.md`](deployment.md) |
| **Specific decisions** | [`adr/`](adr/) |

The split is intentional: `how-it-works.md` answers *what happens at runtime*;
ADRs answer *why we chose that over the alternatives*. Don't mix them.

## Historical / contributor-only

These are preserved snapshots from earlier phases and are not part of the
user-facing documentation:

- [`/IDEA.md`](../IDEA.md) — long-form design exploration (v1).
- [`/PLAN.md`](../PLAN.md) — historical phased plan for v1.
- [`/HANDOFF.md`](../HANDOFF.md) — handoff snapshot.
- [`/ARCHITECTURE.md`](../ARCHITECTURE.md) — architecture walkthrough of the
  bloom engine.
- [`/bench/FST-POC-PLAN.md`](../bench/FST-POC-PLAN.md) — FST POC implementation
  contract.
