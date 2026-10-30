package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/NSXBet/fastvuln/internal/s3store"
)

// s3Flags are shared by publish / fetch / verified.
type s3Flags struct {
	bucket, prefix, endpoint, region *string
}

func addS3Flags(fs *flag.FlagSet) s3Flags {
	return s3Flags{
		bucket:   fs.String("bucket", os.Getenv("FASTVULN_S3_BUCKET"), "S3 bucket (default $FASTVULN_S3_BUCKET)"),
		prefix:   fs.String("prefix", envOr("FASTVULN_S3_PREFIX", "fastvuln/v3"), "key prefix (default $FASTVULN_S3_PREFIX or fastvuln/v3)"),
		endpoint: fs.String("endpoint", os.Getenv("FASTVULN_S3_ENDPOINT"), "S3-compatible endpoint, path-style (MinIO, LocalStack); empty = AWS"),
		region:   fs.String("region", envOr("AWS_REGION", "us-east-1"), "AWS region"),
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// store builds the client from the default AWS credential chain: OIDC-assumed
// role in GitHub Actions, IRSA in the cluster, env/profile locally.
func (f s3Flags) store(ctx context.Context) *s3store.Store {
	if *f.bucket == "" {
		fail("--bucket (or $FASTVULN_S3_BUCKET) is required")
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(*f.region))
	if err != nil {
		fail("aws config: %v", err)
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		if *f.endpoint != "" {
			o.BaseEndpoint = aws.String(*f.endpoint)
			o.UsePathStyle = true
		}
	})
	return &s3store.Store{API: client, Bucket: *f.bucket, Prefix: *f.prefix}
}

func fail(format string, args ...any) {
	slog.Error(fmt.Sprintf(format, args...))
	os.Exit(1)
}

func printPointer(p *s3store.Pointer) {
	b, _ := json.MarshalIndent(p, "", "  ")
	fmt.Println(string(b))
}

// publish makes a bundle live. Refuses a bundle that doesn't unpack, that would
// move a shard's cursor backwards or drop a shard (unless --force: a deliberate
// rollback), or that loses a race with another publisher.
func runPublish(args []string) {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	in := fs.String("in", "bundle.tar.gz", "bundle to publish")
	force := fs.Bool("force", false, "skip the regression check (rollback)")
	sf := addS3Flags(fs)
	_ = fs.Parse(args)

	ctx := context.Background()
	b, err := os.ReadFile(*in)
	if err != nil {
		fail("read %s: %v", *in, err)
	}
	p, err := sf.store(ctx).Publish(ctx, b, s3store.PublishOptions{Force: *force})
	if err != nil {
		fail("publish: %v", err)
	}
	printPointer(p)
}

// fetch downloads the live bundle (verified against current.json) and prints
// the pointer, whose sha256 a later `verified` call must quote.
func runFetch(args []string) {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	out := fs.String("out", "bundle.tar.gz", "where to write the live bundle")
	sf := addS3Flags(fs)
	_ = fs.Parse(args)

	ctx := context.Background()
	p, b, err := sf.store(ctx).Download(ctx)
	if err != nil {
		fail("fetch: %v", err)
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		fail("write %s: %v", *out, err)
	}
	printPointer(p)
}

// verified records that a run checked OSV and found nothing to apply to the
// bundle with --sha256, advancing current.json's verified_at — the freshness
// signal consumers alert on.
func runVerified(args []string) {
	fs := flag.NewFlagSet("verified", flag.ExitOnError)
	sha := fs.String("sha256", "", "sha256 of the bundle the run started from (from fetch)")
	sf := addS3Flags(fs)
	_ = fs.Parse(args)

	if *sha == "" {
		fail("--sha256 is required")
	}
	ctx := context.Background()
	p, err := sf.store(ctx).Verified(ctx, *sha)
	if err != nil {
		fail("verified: %v", err)
	}
	printPointer(p)
}
