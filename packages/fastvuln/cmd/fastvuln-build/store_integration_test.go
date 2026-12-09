package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/s3"
)

// The workflows' exact command sequence against a real S3 API (LocalStack in
// CI): build-full → publish; fetch → apply-delta → publish; a no-op run →
// verified; drift; and an engine reading it all through stream.Source.
// Runs only when FASTVULN_S3_ENDPOINT is set (credentials via the usual AWS_*
// variables).
func TestIntegrationS3Pipeline(t *testing.T) {
	endpoint := os.Getenv("FASTVULN_S3_ENDPOINT")
	bucket := os.Getenv("FASTVULN_S3_BUCKET")
	if endpoint == "" || bucket == "" {
		t.Skip("FASTVULN_S3_ENDPOINT / FASTVULN_S3_BUCKET not set")
	}
	t.Setenv("FASTVULN_OCI_REPO", "")
	prefix := "pipeline-it/" + time.Now().Format("20060102T150405.000000000")
	t.Setenv("FASTVULN_S3_PREFIX", prefix)
	ctx := context.Background()
	empty := ""
	sf := storeFlags{oci: &empty, ociSource: &empty, bucket: &bucket, prefix: &prefix, endpoint: &endpoint, region: aws.String("us-east-1")}
	st := sf.store(ctx)
	if _, err := st.Backend.(*s3.Backend).API.(*awss3.Client).CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: &bucket}); err != nil {
		t.Logf("create bucket (may exist): %v", err)
	}
	pipeline(t, st)
}

// The same sequence against a real OCI registry (registry:3 in CI). Runs only
// when FASTVULN_OCI_TEST_REGISTRY is set, e.g. http://127.0.0.1:5000.
func TestIntegrationOCIPipeline(t *testing.T) {
	registry := os.Getenv("FASTVULN_OCI_TEST_REGISTRY")
	if registry == "" {
		t.Skip("FASTVULN_OCI_TEST_REGISTRY not set")
	}
	ref := strings.TrimSuffix(registry, "/") + "/pipeline-it/" + time.Now().Format("20060102t150405.000000000") + ":current"
	t.Setenv("FASTVULN_OCI_REPO", ref)
	empty := ""
	sf := storeFlags{oci: &ref, ociSource: &empty}
	pipeline(t, sf.store(context.Background()))
}

func pipeline(t *testing.T, st *stream.Store) {
	ctx := context.Background()

	osv := &fakeOSV{
		zip:      zipWith(t, map[string]string{"GHSA-old.json": advOld}),
		modified: "2026-05-27T10:00:00Z,npm/GHSA-old.json\n",
		records:  map[string]string{"/npm/GHSA-old.json": advOld, "/npm/GHSA-new.json": advNew},
	}
	srv := httptest.NewServer(osv)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	path := func(n string) string { return filepath.Join(dir, n) }

	// build-full workflow
	runBuildFull([]string{"--ecosystems=npm", "--base-url=" + srv.URL, "--out=" + path("full.tar")})
	runPublish([]string{"--in=" + path("full.tar")})

	// consumer comes up on the published bundle
	src := &stream.Source{Store: st}
	e, err := fst.Open(ctx, fst.Config{Shards: []string{"npm"}, RefreshInterval: time.Hour}, src)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if e.Check("npm", "lodash", "4.17.20") != fst.VerdictVulnerable || e.Check("npm", "lodash", "5.0.0") != fst.VerdictNotVulnerable {
		t.Fatal("consumer not serving the full bundle")
	}

	// build-delta workflow, something new upstream
	osv.modified = "2026-05-27T12:00:00.5Z,npm/GHSA-new.json\n" + osv.modified
	runFetch([]string{"--out=" + path("in.tar")})
	runApplyDelta([]string{"--base-url=" + srv.URL, "--in=" + path("in.tar"), "--out=" + path("out.tar")})
	runPublish([]string{"--in=" + path("out.tar")})
	if err := e.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if e.Check("npm", "lodash", "5.0.0") != fst.VerdictVulnerable || e.Check("npm", "lodash", "4.17.20") != fst.VerdictVulnerable {
		t.Fatal("consumer did not pick up the delta (or lost the old advisory)")
	}
	before, _ := e.Snapshot()

	// A developer machine: sync into a local database and query it mapped.
	t.Setenv("FASTVULN_LOG_DIR", t.TempDir()) // a sync prunes the log: not the real one
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st, MinInterval: -1}); err != nil || res.Outcome != fastvuln.SyncInstalled {
		t.Fatalf("sync: %+v %v", res, err)
	}
	if res, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st, MinInterval: -1}); err != nil || res.Outcome != fastvuln.SyncUnchanged {
		t.Fatalf("second sync: %+v %v (want a conditional read that finds no change)", res, err)
	}
	local, err := db.Engine()
	if err != nil {
		t.Fatal(err)
	}
	if local.Check("npm", "lodash", "5.0.0") != fst.VerdictVulnerable {
		t.Fatal("local database misses the delta")
	}
	_ = local.Close()

	// build-delta workflow, nothing new: no bundle written, verified_at moves.
	p, _, err := st.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	runFetch([]string{"--out=" + path("in2.tar")})
	runApplyDelta([]string{"--base-url=" + srv.URL, "--in=" + path("in2.tar"), "--out=" + path("out2.tar")})
	if _, err := os.Stat(path("out2.tar")); !os.IsNotExist(err) {
		t.Fatal("no-op delta wrote a bundle")
	}
	time.Sleep(10 * time.Millisecond)
	runVerified([]string{"--min-interval=0", "--sha256=" + p.Sha256})
	if err := e.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := e.Snapshot()
	if !after.VerifiedAt.After(before.VerifiedAt) || after.LoadedAt != before.LoadedAt {
		t.Fatalf("no-op run: VerifiedAt %v → %v (want later), LoadedAt %v → %v (want same)", before.VerifiedAt, after.VerifiedAt, before.LoadedAt, after.LoadedAt)
	}

	// daily drift check: fresh full vs live chain
	osv.zip = zipWith(t, map[string]string{"GHSA-old.json": advOld, "GHSA-new.json": advNew})
	runBuildFull([]string{"--ecosystems=npm", "--base-url=" + srv.URL, "--out=" + path("fresh.tar")})
	runFetch([]string{"--out=" + path("live.tar")})
	var out bytes.Buffer
	if n, err := driftReport(ctx, path("fresh.tar"), path("live.tar"), srv.URL, &out); err != nil || n != 0 {
		t.Fatalf("drift=%d err=%v\n%s", n, err, out.String())
	}

	// an old artifact cannot be published over the live chain
	b, _ := os.ReadFile(path("full.tar"))
	if _, err := st.Publish(ctx, b, stream.PublishOptions{}); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("stale publish: err = %v, want a regression refusal", err)
	}
	// A bundle with a newer cursor that lost most of the live index (a full
	// built from a dump missing records) is refused before it can go live.
	data, err := fst.BuildShardFromRanges("npm", []fst.ExtractedRange{
		{Pkg: "lodash", Intro: "5.0.0", Fixed: "5.0.1", Kind: fst.KindFixedExclusive, Adv: "GHSA-new"},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := &fst.Manifest{Shards: []string{"npm"}, BuiltAt: time.Now()}
	m.SetCursor("npm", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	var shrunk bytes.Buffer
	if err := fst.PackBundleFromResults(&shrunk, m, []*fst.BuildShardResult{{Shard: "npm", Data: data}}); err != nil {
		t.Fatal(err)
	}
	if err := checkShrinkAgainstLive(ctx, st, shrunk.Bytes(), 0.02); err == nil || !strings.Contains(err.Error(), "shrink") {
		t.Fatalf("shrunken candidate: err = %v, want a shrink refusal", err)
	}

	cur, _, _ := st.Current(ctx)
	j, _ := json.Marshal(cur)
	t.Logf("live pointer: %s", j)
}
