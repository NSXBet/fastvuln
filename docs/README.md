# Documentation

Three entry points, by intent:

| If you want to know… | Read |
|---|---|
| **What it does** + quick start | [`/README.md`](../README.md) |
| **The engine guide** | [`fst.md`](fst.md) |
| **How it works** (mechanics, no rationale) | [`how-it-works.md`](how-it-works.md) |
| **Why it's built this way** (high-level) | [`why.md`](why.md) |
| **Why the FST, and why not bloom/other filters** | [`adr/0001-fst-engine.md`](adr/0001-fst-engine.md) |
| **Benchmarks** (numbers + methodology) | [`benchmarks.md`](benchmarks.md) |
| **Deployment** (orc + snapshot store + pods) | [`deployment.md`](deployment.md) |
| **All design decisions** | [`adr/`](adr/) |

The split is intentional: `how-it-works.md` answers *what happens at runtime*;
ADRs answer *why we chose that over the alternatives*. Don't mix them.

## Historical / contributor-only

- [`/bench/FST-POC-PLAN.md`](../bench/FST-POC-PLAN.md) — the frozen FST POC
  implementation contract (names predate the rename to the primary `fastvuln`
  CLI/workflows; kept as a historical record).
