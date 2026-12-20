# Deployment

How bundles are built, published and consumed. The design is recorded in
[ADR-0010](adr/0010-s3-distribution.md) (S3), [ADR-0011](adr/0011-oci-registry-distribution.md)
(OCI registry / GHCR), [ADR-0009](adr/0009-full-plus-deltas.md)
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
                      │  publish: changed files first, pointer last; pointer write
                      ▼  is conditional (If-Match) and refuses an older cursor
      s3://<bucket>/<prefix>/blobs/<sha256>   one per file, zstd (immutable)
      s3://<bucket>/<prefix>/current.json     (pointer: the list of files)
   or ghcr.io/<owner>/<name>:current → manifest: config = pointer,
                                       one layer per file (immutable blobs)
                      ▲
                      │  conditional GET of current.json per refresh (304 = nothing);
                      │  files downloaded only when the pointer changes; sha256 checked
┌──────────────────────────────────────────────┐
│ consumer: vulndb.Open(…, &stream.Source{…})  │
│  Check() → vulnerable / not_vulnerable / unknown
│  Snapshot() → Cursors, CheckedAt, VerifiedAt  │
└──────────────────────────────────────────────┘
```

The workflows publish to S3 when the `FASTVULN_S3_BUCKET` repo variable
exists, else to the OCI registry stream named by `FASTVULN_OCI_REPO`, else
they fall back to the POC path: the bundle is a GH Actions artifact and
build-delta continues from the newest one. On a registry the pointer write is
not atomic (no `If-Match` on a tag): the tag is re-read just before the write,
and the concurrency group keeps two publishers apart (ADR-0011).

## What protects a consumer from a bad bundle

| Failure | Guard |
|---|---|
| Delta logic bug, skipped feed row, lost advisory | daily `drift` (fresh full vs live chain, per advisory) → the full is published and the run fails; `validate`'s delta ≡ full check in CI |
| Upstream serves empty/garbled records en masse | `apply-delta --max-shrink` (2%) refuses the delta; a record that doesn't parse fails the run without advancing the cursor |
| A full built from a dump missing records | `publish --max-shrink` (2%) compares with the live bundle and refuses; the live chain keeps serving and the run fails |
| An old bundle published over a newer one | `publish` refuses any cursor regression or dropped shard (`--force` = deliberate rollback) |
| Two publishers at once | shared concurrency group, and the conditional pointer write fails the loser |
| Half-written or corrupted bundle | content-addressed blobs written before the pointer; sha256 + size of every blob and of every unpacked file against the pointer; sha256 of every file against the manifest, whose own sha256 is the bundle's identity; a file reused from the local database is hashed again |
| A blob that unpacks to more than it declares | the decoder stops at the declared size; the declared sizes are summed against `Store.MaxBundleSize` before anything is downloaded |
| Bundle downloads but won't load (format skew) | the engine keeps its snapshot; `Ack(false)` makes the source retry instead of answering "not modified"; `CheckedAt` stops advancing |
| Pipeline stops running | `verified_at` stops advancing (no-op runs still stamp it) |
| Snapshot can't answer (no bundle, shard missing, unparseable version) | `Check` returns `unknown`, never "not vulnerable" |

## Consumer checklist

```go
// A long-running service (package vulndb; stream, stream/oci, stream/s3).
// A CLI or install hook uses fastvuln.DB.Sync and Check instead (README).

// S3 (ADR-0010)
src := &stream.Source{Store: s3.New(awss3.NewFromConfig(awsCfg), bucket, "fastvuln/v3")}
// or a public OCI stream (ADR-0011), read anonymously
be, err := oci.Parse("ghcr.io/nsxbet/fastvuln-bundle:current")
src := &stream.Source{Store: oci.New(be)}

engine, err := vulndb.Open(ctx, vulndb.Config{Ecosystems: ecosystems, RefreshInterval: time.Minute}, src)
```

- Gate on `Check`; treat `VerdictUnknown` as a lookup failure (fail closed or
  fall back to another source).
- Alert on `now - Snapshot().VerifiedAt` (the publisher's freshness; budget
  ≈ 30 min given the 10-minute cron and its drift) and on
  `now - Snapshot().CheckedAt` (this pod's ability to reach the store).
- `vulndb.Open` fails when there is no bundle yet; don't make it block startup if
  the caller has another source to fall back to.

## Infrastructure (outside this repo)

OCI registry stream (GHCR):

- Repo variable `FASTVULN_OCI_REPO`, e.g. `ghcr.io/nsxbet/fastvuln-bundle:current`
  (lowercase). The workflows push with `GITHUB_TOKEN` (`packages: write`).
- GHCR creates the package private on the first push; make it public in its
  package settings for anonymous consumers.
- Prune untagged package versions (one per publish and per no-op run) with a
  scheduled job; keep the tagged one.

S3 stream:

- A bucket with versioning on. No age-based lifecycle rule on `blobs/` (a
  file that has not changed keeps its blob across bundles, ADR-0016); prune
  with a job that keeps what `current.json` names.
- A GitHub OIDC role for this repo's workflows with `s3:GetObject` and
  `s3:PutObject` on `<prefix>/*`.
- Each consumer's IRSA role with `s3:GetObject` on `<prefix>/*`.
- Repo variables: `FASTVULN_S3_BUCKET`, `FASTVULN_AWS_ROLE_ARN`, and optionally
  `FASTVULN_S3_PREFIX` (default `fastvuln/v3`), `AWS_REGION` (default
  `us-east-1`), `FASTVULN_ECOSYSTEMS` (default
  `npm,PyPI,Go,Packagist`).
- First run: dispatch `Database - Full build` once; it publishes the first pointer.
- After adding an ecosystem to the list, dispatch `Database - Full build`:
  deltas update only the shards the live bundle already has. That first run
  publishes the new shard, then fails its drift check once with
  `<ecosystem>: missing from the chain`. Dispatch it again to confirm it is
  clean. Until it has published, checks for that ecosystem have no answer and
  the install hooks refuse.
- After merging a bundle **format bump**, dispatch `Database - Full build` right away:
  until a bundle in the new format is live, build-delta cannot read the live
  one and fails every run. build-full itself is not blocked — `drift` reports
  an unreadable live bundle as incomparable (exit 3) and the publish proceeds.

## Testing it locally

Any S3 API works (`--endpoint` switches to path-style addressing), and any
OCI registry (an `http://` reference means plain HTTP):

```bash
docker run -d -p 4566:4566 -e SERVICES=s3 localstack/localstack:4.13.0
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test
export FASTVULN_S3_ENDPOINT=http://127.0.0.1:4566 FASTVULN_S3_BUCKET=fastvuln-it
export FASTVULN_S3_ACCESS_KEY=test FASTVULN_S3_SECRET_KEY=test
docker run -d -p 5000:5000 registry:3.0.0
export FASTVULN_OCI_TEST_REGISTRY=http://127.0.0.1:5000
cd packages/fastvuln
go test -count=1 -run Integration -v ./stream/s3/ ./stream/oci/ ./cmd/fastvuln-build/
```

The same tests run in CI (`store-integration` job); the S3 ones pass against
MinIO too.

## Cost envelope

Measured `marisa_ranges` numbers (see [`benchmarks.md`](benchmarks.md)):

| Actor | Bandwidth | RAM |
|---|---|---|
| build-full, npm | ~220 MB OSV zip (measured 2026-10-29) + bundle upload | not measured (the zip is held in memory) |
| build-delta, steady state | modified_id.csv (8.3 MB for npm, 2026-10-29) + changed records | not measured |
| Pod, per refresh | one conditional GET of a ~1 KB pointer (S3) or one HEAD of the tag (OCI) | — |
| Pod, per bundle change | every file of the bundle, compressed (npm+PyPI+Go: 8.2 MB, or 5.4 MB published with `zstd -19`; measured 2026-12-09) | npm ≈ 8 MB heap |
| `fastvuln sync`, per bundle change | the files that changed: 3.5 kB after a delta of 5 packages per shard, the base files of a shard after its compaction or a full build that changed it | — |
