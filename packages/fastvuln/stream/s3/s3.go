// Package s3 is the S3 stream.Backend.
//
// Layout under Prefix:
//
//	bundles/<sha256>.tar   immutable, content-addressed; never overwritten
//	current.json           the stream.Pointer
//
// S3 is strongly read-after-write consistent, and every pointer write is
// conditional on the ETag the publisher read (If-Match, or If-None-Match: *
// when there was none), so the store's race protection is atomic here.
package s3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
)

// API is the subset of *awss3.Client the backend uses.
type API interface {
	GetObject(ctx context.Context, in *awss3.GetObjectInput, opts ...func(*awss3.Options)) (*awss3.GetObjectOutput, error)
	PutObject(ctx context.Context, in *awss3.PutObjectInput, opts ...func(*awss3.Options)) (*awss3.PutObjectOutput, error)
}

// Backend is one bundle stream in one bucket.
type Backend struct {
	API    API
	Bucket string
	// Prefix is prepended to every key, e.g. "fastvuln/v3". No trailing slash.
	Prefix string
}

var _ stream.Backend = (*Backend)(nil)

// New returns a store over one S3 stream.
func New(api API, bucket, prefix string) *stream.Store {
	return &stream.Store{Backend: &Backend{API: api, Bucket: bucket, Prefix: prefix}}
}

func (b *Backend) String() string { return "s3://" + b.Bucket + "/" + b.Prefix }

func (b *Backend) key(rel string) string {
	if b.Prefix == "" {
		return rel
	}
	return strings.TrimSuffix(b.Prefix, "/") + "/" + rel
}

func (b *Backend) pointerKey() string { return b.key("current.json") }

// GetPointer implements stream.Backend; the version is the ETag.
func (b *Backend) GetPointer(ctx context.Context, ifNoneMatch string) ([]byte, string, error) {
	in := &awss3.GetObjectInput{Bucket: &b.Bucket, Key: aws.String(b.pointerKey())}
	if ifNoneMatch != "" {
		in.IfNoneMatch = aws.String(ifNoneMatch)
	}
	out, err := b.API.GetObject(ctx, in)
	if err != nil {
		switch apiCode(err) {
		case "NoSuchKey", "NotFound":
			return nil, "", stream.ErrNoPointer
		case "NotModified":
			return nil, "", stream.ErrNotModified
		}
		return nil, "", fmt.Errorf("s3: get %s: %w", b.pointerKey(), err)
	}
	defer out.Body.Close()
	body, err := io.ReadAll(io.LimitReader(out.Body, 1<<20))
	if err != nil {
		return nil, "", fmt.Errorf("s3: read %s: %w", b.pointerKey(), err)
	}
	return body, aws.ToString(out.ETag), nil
}

// PutPointer implements stream.Backend.
func (b *Backend) PutPointer(ctx context.Context, body []byte, _ *stream.Pointer, version string) error {
	in := &awss3.PutObjectInput{
		Bucket:       &b.Bucket,
		Key:          aws.String(b.pointerKey()),
		Body:         bytes.NewReader(body),
		ContentType:  aws.String("application/json"),
		CacheControl: aws.String("no-cache"),
	}
	if version == "" {
		in.IfNoneMatch = aws.String("*")
	} else {
		in.IfMatch = aws.String(version)
	}
	if _, err := b.API.PutObject(ctx, in); err != nil {
		if c := apiCode(err); c == "PreconditionFailed" || c == "ConditionalRequestConflict" {
			return stream.ErrConcurrentPublish
		}
		return fmt.Errorf("s3: put %s: %w", b.pointerKey(), err)
	}
	return nil
}

// PutBundle implements stream.Backend.
func (b *Backend) PutBundle(ctx context.Context, sha string, bundle []byte) (string, error) {
	key := b.key("bundles/" + sha + ".tar")
	_, err := b.API.PutObject(ctx, &awss3.PutObjectInput{
		Bucket:      &b.Bucket,
		Key:         &key,
		Body:        bytes.NewReader(bundle),
		ContentType: aws.String("application/x-tar"),
		IfNoneMatch: aws.String("*"), // content-addressed: an existing key already holds these bytes
	})
	if err != nil && apiCode(err) != "PreconditionFailed" {
		return "", fmt.Errorf("s3: put %s: %w", key, err)
	}
	return key, nil
}

// GetBundle implements stream.Backend.
func (b *Backend) GetBundle(ctx context.Context, p *stream.Pointer) (io.ReadCloser, error) {
	out, err := b.API.GetObject(ctx, &awss3.GetObjectInput{Bucket: &b.Bucket, Key: &p.Key})
	if err != nil {
		return nil, fmt.Errorf("s3: get %s: %w", p.Key, err)
	}
	return out.Body, nil
}

func apiCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}
