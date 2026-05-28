package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/NSXBet/fastvuln/filter"
)

// S3Config configures an S3-compatible SnapshotStore (AWS S3, MinIO, etc).
type S3Config struct {
	Endpoint  string
	Bucket    string
	Key       string
	AccessKey string
	SecretKey string
	UseSSL    bool
	Region    string
}

// S3 persists snapshots to a single S3 object. PutObject is atomic on S3 and
// MinIO, so concurrent Loads either see the previous object or the new one.
type S3 struct {
	cli    *minio.Client
	bucket string
	key    string
}

// NewS3 constructs an S3 store. Bucket is assumed to already exist.
func NewS3(cfg S3Config) (*S3, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" || cfg.Key == "" {
		return nil, errors.New("store: S3Config requires Endpoint, Bucket and Key")
	}
	cli, err := minio.New(cfg.Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, ""),
		Secure: cfg.UseSSL,
		Region: cfg.Region,
	})
	if err != nil {
		return nil, fmt.Errorf("store: minio.New: %w", err)
	}
	return &S3{cli: cli, bucket: cfg.Bucket, key: cfg.Key}, nil
}

// Load fetches the snapshot object. Returns ErrNoSnapshot if absent.
func (s *S3) Load(ctx context.Context) (*filter.Filter, error) {
	obj, err := s.cli.GetObject(ctx, s.bucket, s.key, minio.GetObjectOptions{})
	if err != nil {
		return nil, fmt.Errorf("store: s3 get: %w", err)
	}
	defer obj.Close()
	f, err := filter.ReadFrom(obj)
	if err != nil {
		errResp := minio.ToErrorResponse(err)
		if errResp.Code == "NoSuchKey" || errResp.Code == "NoSuchBucket" {
			return nil, ErrNoSnapshot
		}
		return nil, fmt.Errorf("store: s3 read: %w", err)
	}
	return f, nil
}

// Save uploads the snapshot. PutObject is atomic — readers see either the old
// or the new full object, never a partial write.
func (s *S3) Save(ctx context.Context, f *filter.Filter) error {
	var buf bytes.Buffer
	if _, err := f.WriteTo(&buf); err != nil {
		return err
	}
	body := buf.Bytes()
	_, err := s.cli.PutObject(ctx, s.bucket, s.key,
		bytes.NewReader(body), int64(len(body)),
		minio.PutObjectOptions{ContentType: "application/octet-stream"},
	)
	if err != nil {
		return fmt.Errorf("store: s3 put: %w", err)
	}
	return nil
}
