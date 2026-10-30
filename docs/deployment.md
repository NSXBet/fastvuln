# Deployment

How bundles are built, published and consumed. The design is recorded in
[ADR-0010](adr/0010-s3-distribution.md) (S3), [ADR-0009](adr/0009-full-plus-deltas.md)
(full + deltas) and [ADR-0004](adr/0004-lsm-incremental.md) (the delta layer).

## Shape

```
          GitHub Actions (concurrency group "fastvuln-publish": one publisher at a time)
┌──────────────────────────────────────────────┐   ┌───────────────────────────────────────┐
│ build-full — daily                            │   │ build-delta — every 10 min            │
│  build-full from OSV all.zip                  │   │  fetch the LIVE bundle                │
│  apply-delta (catch up with the modified feed)│   │  apply-delta (refuses >2% shrink)     │
│  drift: compare with the live chain           │   │  changed?  publish                    │
│  publish  →  fail the run if there was drift  │   │  no-op?    verified (verified_at)     │
└──────────────────────────────────────────────┘   └───────────────────────────────────────┘
                      │  publish: bundle first, pointer last; pointer write is
                      ▼  conditional (If-Match) and refuses an older cursor
      s3://<bucket>/<prefix>/bundles/<sha256>.tar        (immutable)
      s3://<bucket>/<prefix>/current.json                (pointer)
                      ▲
                      │  conditional GET of current.json per refresh (304 = nothing);
                      │  bundle downloaded only when the pointer changes; sha256 checked
┌──────────────────────────────────────────────┐
│ consumer pod: fst.Open(…, &s3store.Source{…}) │
│  Check() → vulnerable / not_vulnerable / unknown
│  Snapshot() → Cursors, CheckedAt, VerifiedAt  │
└──────────────────────────────────────────────┘
```

Without the `FASTVULN_S3_BUCKET` repo variable the workflows fall back to the
POC path: the bundle is a GH Actions artifact and build-delta continues from
the newest one.

## What protects a consumer from a bad bundle

| Failure | Guard |
|---|---|
| Delta logic bug, skipped feed row, lost advisory | daily `drift` (fresh full vs live chain, per advisory) → the full is published and the run fails; `validate`'s delta ≡ full check in CI |
| Upstream serves empty/garbled records en masse | `apply-delta --max-shrink` (2%) refuses the delta; a record that doesn't parse fails the run without advancing the cursor |
| A full built from a dump missing records | `publish --max-shrink` (2%) compares with the live bundle and refuses; the live chain keeps serving and the run fails |
| An old bundle published over a newer one | `publish` refuses any cursor regression or dropped shard (`--force` = deliberate rollback) |
| Two publishers at once | shared concurrency group, and the conditional pointer write fails the loser |
| Half-written or corrupted bundle | content-addressed object written before the pointer; sha256 + size of the whole bundle against the pointer; sha256 of every file inside it |
| Bundle downloads but won't load (format skew) | the engine keeps its snapshot; `Ack(false)` makes the source retry instead of answering "not modified"; `CheckedAt` stops advancing |
| Pipeline stops running | `verified_at` stops advancing (no-op runs still stamp it) |
| Snapshot can't answer (no bundle, shard missing, unparseable version) | `Check` returns `unknown`, never "not vulnerable" |

## Consumer checklist

```go
src := &s3store.Source{Store: &s3store.Store{API: s3.NewFromConfig(awsCfg), Bucket: bucket, Prefix: "fastvuln/v3"}}
engine, err := fst.Open(ctx, fst.Config{Shards: shards, RefreshInterval: time.Minute}, src)
```

- Gate on `Check`; treat `VerdictUnknown` as a lookup failure (fail closed or
  fall back to another source).
- Alert on `now - Snapshot().VerifiedAt` (the publisher's freshness; budget
  ≈ 30 min given the 10-minute cron and its drift) and on
  `now - Snapshot().CheckedAt` (this pod's ability to reach S3).
- `fst.Open` fails when there is no bundle yet; don't make it block startup if
  the caller has another source to fall back to.

## Infrastructure (outside this repo)

- A bucket with versioning on. No age-based lifecycle rule on `bundles/` (see
  ADR-0010); prune with a job that keeps the live key.
- A GitHub OIDC role for this repo's workflows with `s3:GetObject` and
  `s3:PutObject` on `<prefix>/*`.
- Each consumer's IRSA role with `s3:GetObject` on `<prefix>/*`.
- Repo variables: `FASTVULN_S3_BUCKET`, `FASTVULN_AWS_ROLE_ARN`, and optionally
  `FASTVULN_S3_PREFIX` (default `fastvuln/v3`), `AWS_REGION` (default
  `us-east-1`), `FASTVULN_ECOSYSTEMS` (default `npm`; e.g.
  `npm,PyPI,Go,Maven,NuGet`).
- First run: dispatch `build-full` once; it publishes the first pointer.
- After merging a bundle **format bump**, dispatch `build-full` right away:
  until a bundle in the new format is live, build-delta cannot read the live
  one and fails every run. build-full itself is not blocked — `drift` reports
  an unreadable live bundle as incomparable (exit 3) and the publish proceeds.

## Testing it locally

Any S3 API works (`--endpoint` switches to path-style addressing):

```bash
docker run -d -p 4566:4566 -e SERVICES=s3 localstack/localstack:4.13.0
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test
export FASTVULN_S3_ENDPOINT=http://127.0.0.1:4566 FASTVULN_S3_BUCKET=fastvuln-it
export FASTVULN_S3_ACCESS_KEY=test FASTVULN_S3_SECRET_KEY=test
go test -count=1 -run Integration -v ./internal/s3store/ ./cmd/fastvuln/
```

The same tests run in CI (`s3-integration` job) and pass against MinIO too.

## Cost envelope

Measured `fst_ranges` numbers (see [`benchmarks.md`](benchmarks.md)):

| Actor | Bandwidth | RAM |
|---|---|---|
| build-full, npm | ~220 MB OSV zip (measured 2026-10-29) + bundle upload | not measured (the zip is held in memory) |
| build-delta, steady state | modified_id.csv (8.3 MB for npm, 2026-10-29) + changed records | not measured |
| Pod, per refresh | one conditional GET of a ~1 KB pointer | — |
| Pod, per bundle change | the bundle (npm ≈ 6 MB; npm+PyPI+Go ≈ 13 MB) | npm ≈ 8.5 MB heap |
