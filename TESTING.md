# Testing guide

Three ways to convince yourself fastvuln works: a Swagger UI to click around, a
shell script that drives the API with curl, and an automated CI suite that does
the same checks unattended.

---

## 1. Manual — Swagger UI (interactive)

```bash
mise install
make bootstrap

# Pick one:
make run            # real OSV data (npm, Hex, crates.io) — ~30s first boot
make run-static     # offline; checked-in fixtures — instant boot
```

Then open **http://localhost:8088/docs**. Three ready-made example requests
(`lodash`, `clean`, `unsupported`) are wired up — click *Try it out → Execute*.

What to look for in the response:

- **`X-Fastvuln-Path`** header: `fast` (cache hit) | `slow` (proxied to OSV) | `unsupported` (shard not loaded).
- **`{"vulns":[]}`** when fast; real OSV payload when slow.
- The proxy logs every request to stdout — keep the terminal visible to see
  `level=INFO msg=query path=... elapsed=...` lines.

Other useful URLs:

| URL | Purpose |
|---|---|
| `http://localhost:8088/healthz` | Readiness probe |
| `http://localhost:8088/stats` | `cache_hit_clean`, `cache_miss`, `cache_hit_ratio`, per-shard sizing |
| `http://localhost:8088/openapi.yaml` | Raw OpenAPI 3 spec |

---

## 2. Manual — curl driver (`make smoke` / `scripts/smoke.sh`)

For when you want a one-shot, scriptable check (e.g. before opening a PR):

```bash
make smoke                              # real OSV (default)
FASTVULN_MODE=static make smoke         # offline static fixtures
PORT=18088 FASTVULN_MODE=real make smoke
```

The script:

1. Builds `tmp/osv-proxy`.
2. Boots it in the background, logs → `tmp/proxy.log`.
3. Waits for `/healthz`.
4. Hits four representative scenarios with curl:
   - **known-vuln** → must return `X-Fastvuln-Path: slow`, status 200.
   - **likely-clean** (random package name) → must return `fast`, status 200, `{"vulns":[]}`.
   - **second random** → `fast` again.
   - **unsupported shard** → `unsupported`, status 404.
5. Prints `/stats` and the last 10 log lines.
6. Shuts the proxy down and exits non-zero on any assertion failure.

Successful run ends with `SMOKE OK`. Failure ends with `SMOKE FAILED` and a
non-zero exit code.

---

## 3. Automated — CI (`make e2e` / `make e2e-real`)

Two suites, two `make` targets, two CI jobs.

### Every PR — `make e2e` (deterministic, mocked OSV)

`e2e/e2e_test.go` + `e2e/osvproxy_test.go` boot the real binaries (`cmd/fastvuln`
and `examples/osv-proxy`) against an **httptest** mock that fakes both:

- the OSV GCS bucket (`/<shard>/all.zip`, `/<shard>/modified_id.csv`), and
- the OSV query API (`/v1/query`).

What's asserted:

- **Cold start** downloads each ecosystem's `all.zip` exactly once.
- **Cache hit** → 200, `X-Fastvuln-Path: fast`, body `{"vulns":[]}`, **no
  upstream call observed**.
- **Cache miss** → 200, `X-Fastvuln-Path: slow`, **exactly +1 upstream call**,
  body forwarded verbatim from the upstream.
- **Unsupported shard** → 404, `X-Fastvuln-Path: unsupported`.
- **`/stats` counters** reflect every query (`cache_hit_clean`, `cache_miss`,
  `unsupported_shard`, `total_requests`).
- **Structured logs** contain `path=fast`, `path=slow`, `path=unsupported`,
  `msg="refresh ok"`, `msg=listening` (grepped from the captured stdout).
- **Hot reload**: edit the YAML on disk → poll `/stats` → assert `revision`
  increments and `shards` changes — without process restart.
- **Graceful degradation**: kill the upstream → assert old snapshot still serves.
- **Near-real-time overlay** (`TestE2E_Overlay_CatchesNewAdvisoryWithoutRestart`):
  boot proxy with overlay enabled (250 ms poll); publish a new advisory in the
  mock `modified_id.csv` mid-test; assert that the same query that was `fast`
  before becomes `slow` within a few hundred ms, **without a process restart**,
  and that `/stats` reports `overlay.npm.Size: 1` with an advanced cursor.

Runs on every push and PR (`.github/workflows/ci.yml` → `e2e` job).

### Nightly — `make e2e-real` (against real OSV.dev)

`e2e/realosv_test.go` (build tag `realosv`) does the same flow against the
actual public OSV.dev:

- Downloads the real `Hex` and `crates.io` per-ecosystem dumps.
- Asserts `crates.io/time` (a long-known vulnerable crate) routes to **slow**
  and the upstream returns a non-empty `vulns` array.
- Asserts 50 random package names all route to **fast** and produce
  `cache_hit_ratio ≥ 0.9` in `/stats`.
- Asserts the captured logs evidence the real upstream call.

Gated behind `-tags=realosv` and only runs when `CI=true` or
`FASTVULN_ALLOW_REAL_OSV=1` is set, so it never accidentally hits the public
internet in your unit test loop.

Scheduled daily 06:00 UTC + on-demand via `workflow_dispatch`
(`.github/workflows/real-osv.yml`). **Never blocks PR merges** — it's an
early-warning that the OSV layout or our integration drifted.

To run it locally:

```bash
FASTVULN_ALLOW_REAL_OSV=1 make e2e-real
```

---

## Cheat sheet

```
make ci          # lint + race tests + property tests
make e2e         # deterministic e2e (mock OSV); runs on every PR
make e2e-real    # nightly: real OSV.dev; opt-in locally
make smoke       # manual curl driver against the running proxy
make run         # boot osv-proxy with real OSV (Swagger at /docs)
make run-static  # boot osv-proxy with offline fixtures
make bench       # microbenchmarks
make ram-proof   # measured RAM report (JSON)
```
