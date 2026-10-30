package s3store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/NSXBet/fastvuln/internal/fst"
)

// Against a real S3 API (MinIO in CI, or AWS): the conditional-request error
// codes and 304 handling the store depends on are the SDK's real ones, not the
// fake's. Runs only when FASTVULN_S3_ENDPOINT is set; see the s3-integration
// CI job for the MinIO setup.
func TestIntegrationRealS3(t *testing.T) {
	endpoint := os.Getenv("FASTVULN_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("FASTVULN_S3_ENDPOINT not set")
	}
	ctx := context.Background()
	client := s3.New(s3.Options{
		BaseEndpoint: aws.String(endpoint),
		Region:       "us-east-1",
		UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(
			os.Getenv("FASTVULN_S3_ACCESS_KEY"), os.Getenv("FASTVULN_S3_SECRET_KEY"), ""),
	})
	bucket := os.Getenv("FASTVULN_S3_BUCKET")
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &bucket}); err != nil {
		t.Logf("create bucket (may already exist): %v", err)
	}
	st := &Store{API: client, Bucket: bucket, Prefix: "it/" + time.Now().Format("20060102T150405.000000000")}

	if _, _, err := st.Current(ctx); !errors.Is(err, ErrNoPointer) {
		t.Fatalf("empty prefix: err = %v, want ErrNoPointer", err)
	}
	p1, err := st.Publish(ctx, bundle(t, "first", t0), PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Republishing identical bytes hits the create-only precondition on the
	// content-addressed key — must be accepted, with a newer cursor elsewhere.
	if _, err := st.Publish(ctx, bundle(t, "first", t0), PublishOptions{}); err != nil {
		t.Fatalf("idempotent republish: %v", err)
	}
	if _, err := st.Publish(ctx, bundle(t, "older", t0.Add(-time.Hour)), PublishOptions{}); !errors.Is(err, ErrRegression) {
		t.Fatalf("regression: err = %v", err)
	}

	// Stale ETag → the real PreconditionFailed mapping.
	cur, etag, err := st.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Verified(ctx, cur.Sha256); err != nil {
		t.Fatal(err)
	}
	if err := st.putPointer(ctx, cur, etag); !errors.Is(err, ErrConcurrentPublish) {
		t.Fatalf("stale etag: err = %v, want ErrConcurrentPublish", err)
	}

	// Engine on Source: load, 304 refresh, swap.
	src := &Source{Store: st}
	e, err := fst.Open(ctx, fst.Config{Shards: []string{"npm"}, RefreshInterval: time.Hour}, src)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if e.Check("npm", "first", "1.5.0") != fst.VerdictVulnerable {
		t.Fatal("first not served")
	}
	if _, _, nm, err := st.getPointer(ctx, mustETag(t, st)); err != nil || !nm {
		t.Fatalf("conditional GET with the current ETag: notModified=%v err=%v, want a 304", nm, err)
	}
	if err := e.Refresh(ctx); err != nil {
		t.Fatalf("304 refresh: %v", err)
	}
	if _, err := st.Publish(ctx, bundle(t, "second", t0.Add(time.Minute)), PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := e.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if e.Check("npm", "second", "1.5.0") != fst.VerdictVulnerable {
		t.Fatal("second not swapped in")
	}
	_ = p1
}

func mustETag(t *testing.T, st *Store) string {
	t.Helper()
	_, etag, err := st.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return etag
}
