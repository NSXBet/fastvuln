package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/oci"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/s3"
)

// storeFlags are shared by publish / fetch / verified. The stream is an OCI
// registry tag when --oci is set, else an S3 prefix.
type storeFlags struct {
	oci, ociSource                   *string
	bucket, prefix, endpoint, region *string
}

func addStoreFlags(fs *flag.FlagSet) storeFlags {
	return storeFlags{
		oci:       fs.String("oci", os.Getenv("FASTVULN_OCI_REPO"), "OCI registry stream, e.g. ghcr.io/owner/fastvuln-bundle:current (default $FASTVULN_OCI_REPO); credentials from $FASTVULN_OCI_USERNAME / $FASTVULN_OCI_PASSWORD"),
		ociSource: fs.String("oci-source", os.Getenv("FASTVULN_OCI_SOURCE"), "repository URL written as the image's source annotation (links a GHCR package to its repo)"),
		bucket:    fs.String("bucket", os.Getenv("FASTVULN_S3_BUCKET"), "S3 bucket (default $FASTVULN_S3_BUCKET)"),
		prefix:    fs.String("prefix", envOr("FASTVULN_S3_PREFIX", "fastvuln/v3"), "key prefix (default $FASTVULN_S3_PREFIX or fastvuln/v3)"),
		endpoint:  fs.String("endpoint", os.Getenv("FASTVULN_S3_ENDPOINT"), "S3-compatible endpoint, path-style (MinIO, LocalStack); empty = AWS"),
		region:    fs.String("region", envOr("AWS_REGION", "us-east-1"), "AWS region"),
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// store opens the stream. An OCI stream authenticates with
// $FASTVULN_OCI_USERNAME / $FASTVULN_OCI_PASSWORD, or anonymously. An S3
// stream uses the default AWS credential chain: OIDC-assumed role in GitHub
// Actions, IRSA in the cluster, env/profile locally.
func (f storeFlags) store(ctx context.Context) *stream.Store {
	if *f.oci != "" {
		b, err := oci.Parse(*f.oci)
		if err != nil {
			fail("%v", err)
		}
		b.Username, b.Password = os.Getenv("FASTVULN_OCI_USERNAME"), os.Getenv("FASTVULN_OCI_PASSWORD")
		b.Source = *f.ociSource
		return oci.New(b)
	}
	if *f.bucket == "" {
		fail("set --oci (or $FASTVULN_OCI_REPO) or --bucket (or $FASTVULN_S3_BUCKET)")
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(*f.region))
	if err != nil {
		fail("aws config: %v", err)
	}
	client := awss3.NewFromConfig(cfg, func(o *awss3.Options) {
		if *f.endpoint != "" {
			o.BaseEndpoint = aws.String(*f.endpoint)
			o.UsePathStyle = true
		}
	})
	return s3.New(client, *f.bucket, *f.prefix)
}

func fail(format string, args ...any) {
	slog.Error(fmt.Sprintf(format, args...))
	os.Exit(1)
}

func printPointer(p *stream.Pointer) {
	b, _ := json.MarshalIndent(p, "", "  ")
	fmt.Println(string(b))
}

// publish makes a bundle live. Refuses a bundle that doesn't unpack, that would
// move a shard's cursor backwards or drop a shard, that shrinks a shard of the
// live bundle by more than --max-shrink (unless --force: a deliberate
// rollback), or that loses a race with another publisher.
//
// The shrink check is what protects the live chain from a bad *full* build:
// a dump that exports cleanly but is missing records (an upstream export bug)
// would otherwise replace a good chain, since build-full publishes even when
// drift reports differences. apply-delta has the same guard for deltas.
//
// Each file of the bundle is stored compressed as its own blob, and a file the
// live bundle already has is not uploaded again (ADR-0016): after a delta
// that is the manifest and one delta layer per shard that changed.
func runPublish(args []string) {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	in := fs.String("in", "bundle.tar.gz", "bundle to publish")
	force := fs.Bool("force", false, "skip the regression and shrink checks (rollback), and upload every file again")
	maxShrink := fs.Float64("max-shrink", 0.02, "refuse a bundle with more than this fraction fewer ranges or packages than the live one, per shard (1 = no limit)")
	zstdCmd := fs.String("zstd", os.Getenv("FASTVULN_ZSTD"), `compress with this command instead of the built-in encoder, e.g. "zstd -19": it reads a file on stdin and writes one Zstandard frame on stdout (default $FASTVULN_ZSTD)`)
	sf := addStoreFlags(fs)
	_ = fs.Parse(args)

	// Before any network: a bad --zstd would otherwise fail on the first
	// file, after the shrink check downloaded the live bundle.
	var compress func(ctx context.Context, data []byte) ([]byte, error)
	if *zstdCmd != "" {
		var err error
		if compress, err = externalZstd(*zstdCmd); err != nil {
			fail("publish: %v", err)
		}
	}
	ctx := context.Background()
	b, err := os.ReadFile(*in)
	if err != nil {
		fail("read %s: %v", *in, err)
	}
	st := sf.store(ctx)
	if !*force {
		if err := checkShrinkAgainstLive(ctx, st, b, *maxShrink); err != nil {
			fail("publish: %v", err)
		}
	}
	var uploaded int
	var uploadedBytes int64
	opts := stream.PublishOptions{Force: *force, Stored: func(f stream.File) {
		uploaded++
		uploadedBytes += f.Blob.Size
	}}
	opts.Compress = compress
	p, err := st.Publish(ctx, b, opts)
	if err != nil {
		fail("publish: %v", err)
	}
	var storedBytes int64
	for _, f := range p.Files {
		if f.Blob != nil {
			storedBytes += f.Blob.Size
		}
	}
	slog.Info("published", "bundle", p.Sha256, "files", len(p.Files), "files_uploaded", uploaded, "bytes_uploaded", uploadedBytes,
		"bytes_stored", storedBytes, "bytes_unpacked", p.Size)
	printPointer(p)
}

// externalZstd compresses with a Zstandard command line. The reference
// encoder at a high level finds matches the built-in one does not (it packs
// the base files about a third smaller), and any decoder reads its frames.
// Publish checks that the output decodes back to the file before storing it.
// A command line with no words (FASTVULN_ZSTD set to blanks) is an error, not
// a fall back to the built-in encoder the publisher did not ask for.
func externalZstd(command string) (func(ctx context.Context, data []byte) ([]byte, error), error) {
	argv := strings.Fields(command)
	if len(argv) == 0 {
		return nil, fmt.Errorf("--zstd (or $FASTVULN_ZSTD) is %q: it names no command; unset it for the built-in encoder", command)
	}
	return func(ctx context.Context, data []byte) ([]byte, error) {
		cmd := exec.CommandContext(ctx, argv[0], append(argv[1:], "--quiet", "--stdout")...)
		cmd.Stdin = bytes.NewReader(data)
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("%s: %w: %s", command, err, strings.TrimSpace(errOut.String()))
		}
		return out.Bytes(), nil
	}, nil
}

// fetch downloads the live bundle (every file, verified against
// current.json), writes it as one tarball and prints the pointer, whose
// sha256 a later `verified` call must quote.
func runFetch(args []string) {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	out := fs.String("out", "bundle.tar.gz", "where to write the live bundle")
	sf := addStoreFlags(fs)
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
// bundle with --sha256, advancing the pointer's verified_at — the freshness
// signal consumers alert on.
func runVerified(args []string) {
	fs := flag.NewFlagSet("verified", flag.ExitOnError)
	sha := fs.String("sha256", "", "sha256 of the bundle the run started from (from fetch)")
	every := fs.Duration("min-interval", 5*time.Minute, "leave a pointer verified more recently than this untouched (each write is a new registry manifest); 0 renews every run")
	sf := addStoreFlags(fs)
	_ = fs.Parse(args)

	if *sha == "" {
		fail("--sha256 is required")
	}
	ctx := context.Background()
	st := sf.store(ctx)
	st.VerifyEvery = *every
	p, err := st.Verified(ctx, *sha)
	if err != nil {
		fail("verified: %v", err)
	}
	printPointer(p)
}

// checkShrinkAgainstLive compares the candidate with the live bundle shard by
// shard. No live bundle (first publish) or an unreadable one (an older bundle
// or stream format) passes: there is nothing trustworthy to compare with, and the cursor and
// shard checks in Publish still apply.
func checkShrinkAgainstLive(ctx context.Context, st *stream.Store, candidate []byte, maxShrink float64) error {
	if maxShrink >= 1 {
		return nil
	}
	_, live, err := st.Download(ctx)
	if errors.Is(err, stream.ErrNoPointer) {
		return nil
	}
	if errors.Is(err, stream.ErrOutdatedStream) {
		slog.Warn("publish: live stream is in an older format, skipping the shrink check", "err", err)
		return nil
	}
	if err != nil {
		return err
	}
	_, liveShards, err := fst.UnpackBundleForUpdate(bytes.NewReader(live))
	if err != nil {
		slog.Warn("publish: live bundle unreadable, skipping the shrink check", "err", err)
		return nil
	}
	_, candShards, err := fst.UnpackBundleForUpdate(bytes.NewReader(candidate))
	if err != nil {
		return err
	}
	byName := map[string]*fst.BuildShardResult{}
	for _, r := range candShards {
		byName[r.Shard] = r
	}
	for _, l := range liveShards {
		c, ok := byName[l.Shard]
		if !ok {
			continue // a dropped shard is Publish's regression check
		}
		if err := checkShrink(l, c, maxShrink); err != nil {
			return fmt.Errorf("shard %s vs the live bundle: %w", l.Shard, err)
		}
	}
	return nil
}
