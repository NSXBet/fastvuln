package s3

import (
	"context"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/streamtest"
)

// The conformance suite against a real S3 API (LocalStack in CI, or AWS): the
// conditional-request error codes and 304 handling the backend depends on are
// the SDK's real ones, not the fake's. Runs only when FASTVULN_S3_ENDPOINT is
// set; see the store-integration CI job.
func TestIntegrationRealS3(t *testing.T) {
	endpoint := os.Getenv("FASTVULN_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("FASTVULN_S3_ENDPOINT not set")
	}
	ctx := context.Background()
	client := awss3.New(awss3.Options{
		BaseEndpoint: aws.String(endpoint),
		Region:       "us-east-1",
		UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(
			os.Getenv("FASTVULN_S3_ACCESS_KEY"), os.Getenv("FASTVULN_S3_SECRET_KEY"), ""),
	})
	bucket := os.Getenv("FASTVULN_S3_BUCKET")
	if _, err := client.CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: &bucket}); err != nil {
		t.Logf("create bucket (may already exist): %v", err)
	}
	run := time.Now().Format("20060102T150405.000000000")
	var n atomic.Int64
	streamtest.Run(t, func(*testing.T) stream.Backend {
		return &Backend{API: client, Bucket: bucket, Prefix: "it/" + run + "/" + strconv.FormatInt(n.Add(1), 10)}
	})
}
