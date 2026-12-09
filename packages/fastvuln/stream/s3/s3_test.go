package s3

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/streamtest"
)

// fakeS3 is an in-memory bucket with the conditional semantics the backend
// relies on: If-None-Match on GET (304) and PUT (create-only), If-Match on PUT.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func newFakeS3() *fakeS3 { return &fakeS3{objects: map[string][]byte{}} }

func etagOf(b []byte) string {
	sum := md5.Sum(b)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func apiErr(code string) error { return &smithy.GenericAPIError{Code: code, Message: code} }

func (f *fakeS3) GetObject(_ context.Context, in *awss3.GetObjectInput, _ ...func(*awss3.Options)) (*awss3.GetObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.objects[aws.ToString(in.Key)]
	if !ok {
		return nil, apiErr("NoSuchKey")
	}
	if in.IfNoneMatch != nil && aws.ToString(in.IfNoneMatch) == etagOf(b) {
		return nil, apiErr("NotModified")
	}
	return &awss3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(b)), ETag: aws.String(etagOf(b))}, nil
}

func (f *fakeS3) PutObject(_ context.Context, in *awss3.PutObjectInput, _ ...func(*awss3.Options)) (*awss3.PutObjectOutput, error) {
	key := aws.ToString(in.Key)
	body, _ := io.ReadAll(in.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, exists := f.objects[key]
	if in.IfNoneMatch != nil && aws.ToString(in.IfNoneMatch) == "*" && exists {
		return nil, apiErr("PreconditionFailed")
	}
	if in.IfMatch != nil && (!exists || aws.ToString(in.IfMatch) != etagOf(cur)) {
		return nil, apiErr("PreconditionFailed")
	}
	f.objects[key] = body
	return &awss3.PutObjectOutput{ETag: aws.String(etagOf(body))}, nil
}

func (f *fakeS3) HeadObject(_ context.Context, in *awss3.HeadObjectInput, _ ...func(*awss3.Options)) (*awss3.HeadObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.objects[aws.ToString(in.Key)]
	if !ok {
		return nil, apiErr("NotFound")
	}
	return &awss3.HeadObjectOutput{ETag: aws.String(etagOf(b))}, nil
}

func TestConformance(t *testing.T) {
	streamtest.Run(t, func(*testing.T) stream.Backend {
		return &Backend{API: newFakeS3(), Bucket: "b", Prefix: "fastvuln/v3"}
	})
}

// The key layout consumers and the bucket's IAM policy depend on.
func TestLayout(t *testing.T) {
	f := newFakeS3()
	st := New(f, "b", "fastvuln/v3")
	st.Now = func() time.Time { return streamtest.T0 }
	p, err := st.Publish(context.Background(), streamtest.Bundle(t, "lodash", streamtest.T0), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// One object per stored file, named by the sha256 of its bytes; the
	// empty delta layer is not stored.
	stored := 0
	for _, file := range p.Files {
		if file.Blob == nil {
			continue
		}
		stored++
		b, ok := f.objects["fastvuln/v3/blobs/"+file.Blob.Sha256]
		if !ok || int64(len(b)) != file.Blob.Size {
			t.Fatalf("%s: blob not written at its key (%d bytes, found %v)", file.Path, len(b), ok)
		}
	}
	if stored != len(p.Files)-1 || len(f.objects) != stored+1 {
		t.Fatalf("%d files, %d blobs, %d objects", len(p.Files), stored, len(f.objects))
	}
	if _, ok := f.objects["fastvuln/v3/current.json"]; !ok {
		t.Fatal("current.json not written")
	}
}
