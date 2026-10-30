package s3store

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"github.com/NSXBet/fastvuln/internal/fst"
)

// fakeS3 is an in-memory bucket with the conditional semantics the store
// relies on: If-None-Match on GET (304) and PUT (create-only), If-Match on PUT.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	// beforePut runs inside PutObject before the precondition check, so a test
	// can slip a concurrent write in between a publisher's read and write.
	beforePut func(key string)
}

func newFakeS3() *fakeS3 { return &fakeS3{objects: map[string][]byte{}} }

func etagOf(b []byte) string {
	sum := md5.Sum(b)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func apiErr(code string) error { return &smithy.GenericAPIError{Code: code, Message: code} }

func (f *fakeS3) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.objects[aws.ToString(in.Key)]
	if !ok {
		return nil, apiErr("NoSuchKey")
	}
	if in.IfNoneMatch != nil && aws.ToString(in.IfNoneMatch) == etagOf(b) {
		return nil, apiErr("NotModified")
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(b)), ETag: aws.String(etagOf(b))}, nil
}

func (f *fakeS3) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	key := aws.ToString(in.Key)
	if f.beforePut != nil {
		hook := f.beforePut
		f.beforePut = nil
		hook(key)
	}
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
	return &s3.PutObjectOutput{ETag: aws.String(etagOf(body))}, nil
}

// bundle builds a one-shard npm bundle whose only advisory covers pkg@[1,2).
func bundle(t *testing.T, pkg string, cursor time.Time) []byte {
	t.Helper()
	data, err := fst.BuildShardFromRanges("npm", []fst.ExtractedRange{
		{Pkg: pkg, Intro: "1.0.0", Fixed: "2.0.0", Kind: fst.KindFixedExclusive, Adv: "ADV-" + pkg},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := &fst.Manifest{Shards: []string{"npm"}, BuiltAt: cursor}
	m.SetCursor("npm", cursor)
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, m, []*fst.BuildShardResult{{Shard: "npm", Data: data}}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var t0 = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)

func newStore() (*Store, *fakeS3) {
	f := newFakeS3()
	return &Store{API: f, Bucket: "b", Prefix: "fastvuln/v3", Now: func() time.Time { return t0.Add(time.Hour) }}, f
}

func TestPublishThenDownload(t *testing.T) {
	st, f := newStore()
	b := bundle(t, "lodash", t0)
	p, err := st.Publish(context.Background(), b, PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Key != "fastvuln/v3/bundles/"+p.Sha256+".tar" || !p.Cursors["npm"].Equal(t0) {
		t.Fatalf("pointer = %+v", p)
	}
	if _, ok := f.objects["fastvuln/v3/current.json"]; !ok {
		t.Fatal("current.json not written")
	}
	got, body, err := st.Download(context.Background())
	if err != nil || got.Sha256 != p.Sha256 || !bytes.Equal(body, b) {
		t.Fatalf("Download = %+v, %d bytes, %v", got, len(body), err)
	}
}

func TestPublishRefusesInvalidBundle(t *testing.T) {
	st, f := newStore()
	if _, err := st.Publish(context.Background(), []byte("not a tar"), PublishOptions{}); err == nil {
		t.Fatal("published garbage")
	}
	if len(f.objects) != 0 {
		t.Fatalf("wrote %d objects for a rejected bundle", len(f.objects))
	}
}

func TestPublishRefusesRegression(t *testing.T) {
	ctx := context.Background()
	st, _ := newStore()
	if _, err := st.Publish(ctx, bundle(t, "a", t0.Add(time.Minute)), PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Publish(ctx, bundle(t, "b", t0), PublishOptions{}); !errors.Is(err, ErrRegression) {
		t.Fatalf("older cursor: err = %v, want ErrRegression", err)
	}
	if _, err := st.Publish(ctx, bundle(t, "b", t0), PublishOptions{Force: true}); err != nil {
		t.Fatalf("forced rollback: %v", err)
	}
}

func TestPublishRefusesDroppedShard(t *testing.T) {
	ctx := context.Background()
	st, _ := newStore()
	if _, err := st.Publish(ctx, bundle(t, "a", t0), PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	// Pretend the live bundle also carries PyPI.
	p, etag, _ := st.Current(ctx)
	p.Shards = append(p.Shards, "PyPI")
	if err := st.putPointer(ctx, p, etag); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Publish(ctx, bundle(t, "b", t0.Add(time.Hour)), PublishOptions{}); !errors.Is(err, ErrRegression) {
		t.Fatalf("dropped shard: err = %v, want ErrRegression", err)
	}
}

func TestPublishLosesRaceCleanly(t *testing.T) {
	ctx := context.Background()
	st, f := newStore()
	if _, err := st.Publish(ctx, bundle(t, "a", t0), PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	// Another publisher lands between our read of current.json and our write.
	other := bundle(t, "other", t0.Add(2*time.Minute))
	f.beforePut = func(key string) {
		f.beforePut = func(string) {
			if _, err := (&Store{API: f, Bucket: "b", Prefix: "fastvuln/v3"}).Publish(ctx, other, PublishOptions{}); err != nil {
				t.Errorf("concurrent publish: %v", err)
			}
		}
	}
	if _, err := st.Publish(ctx, bundle(t, "mine", t0.Add(time.Minute)), PublishOptions{}); !errors.Is(err, ErrConcurrentPublish) {
		t.Fatalf("err = %v, want ErrConcurrentPublish", err)
	}
	p, _, _ := st.Current(ctx)
	if !p.Cursors["npm"].Equal(t0.Add(2 * time.Minute)) {
		t.Fatalf("live pointer = %+v, want the other publisher's", p)
	}
}

func TestVerifiedOnlyMovesVerifiedAt(t *testing.T) {
	ctx := context.Background()
	st, _ := newStore()
	p, err := st.Publish(ctx, bundle(t, "a", t0), PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	st.Now = func() time.Time { return t0.Add(5 * time.Hour) }
	v, err := st.Verified(ctx, p.Sha256)
	if err != nil {
		t.Fatal(err)
	}
	if v.Sha256 != p.Sha256 || !v.PublishedAt.Equal(p.PublishedAt) || !v.VerifiedAt.Equal(t0.Add(5*time.Hour)) {
		t.Fatalf("after Verified: %+v", v)
	}
	if _, err := st.Verified(ctx, "some-other-sha"); !errors.Is(err, ErrConcurrentPublish) {
		t.Fatalf("stale run vouching: err = %v, want ErrConcurrentPublish", err)
	}
}

func TestDownloadDetectsTamperedBundle(t *testing.T) {
	ctx := context.Background()
	st, f := newStore()
	p, err := st.Publish(ctx, bundle(t, "a", t0), PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f.objects[p.Key] = append([]byte(nil), f.objects[p.Key]...)
	f.objects[p.Key][100] ^= 0xFF
	if _, _, err := st.Download(ctx); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("err = %v, want ErrIntegrity", err)
	}
}

func openEngine(t *testing.T, src *Source) *fst.Engine {
	t.Helper()
	e, err := fst.Open(context.Background(), fst.Config{Shards: []string{"npm"}, RefreshInterval: time.Hour}, src)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// The consumer path end to end: an engine on Source loads the live bundle,
// treats a pointer that only refreshed verified_at as "not modified", swaps
// when a new bundle is published, and keeps serving through a broken one.
func TestSourceDrivesEngineRefresh(t *testing.T) {
	ctx := context.Background()
	st, f := newStore()
	p1, err := st.Publish(ctx, bundle(t, "first", t0), PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	src := &Source{Store: st}
	e := openEngine(t, src)
	if e.Check("npm", "first", "1.5.0") != fst.VerdictVulnerable {
		t.Fatal("first bundle not served")
	}
	info, _ := e.Snapshot()
	if !info.VerifiedAt.Equal(p1.VerifiedAt) {
		t.Fatalf("VerifiedAt = %v, want %v", info.VerifiedAt, p1.VerifiedAt)
	}

	// No change at all: one conditional GET, 304.
	if err := e.Refresh(ctx); err != nil {
		t.Fatalf("unchanged refresh: %v", err)
	}

	// A no-op publisher run: same bundle, fresher verified_at.
	st.Now = func() time.Time { return t0.Add(3 * time.Hour) }
	if _, err := st.Verified(ctx, p1.Sha256); err != nil {
		t.Fatal(err)
	}
	if err := e.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if info, _ = e.Snapshot(); !info.VerifiedAt.Equal(t0.Add(3 * time.Hour)) {
		t.Fatalf("VerifiedAt after no-op run = %v", info.VerifiedAt)
	}

	// A new bundle.
	if _, err := st.Publish(ctx, bundle(t, "second", t0.Add(time.Minute)), PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := e.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if e.Check("npm", "second", "1.5.0") != fst.VerdictVulnerable || e.Check("npm", "first", "1.5.0") != fst.VerdictNotVulnerable {
		t.Fatal("second bundle not swapped in")
	}

	// A pointer whose bundle bytes are corrupt: refresh fails, the engine
	// keeps serving "second", and the verified_at it reports is still the
	// loaded bundle's, not the broken one's.
	cur, _, _ := st.Current(ctx)
	before, _ := e.Snapshot()
	f.objects[cur.Key] = []byte("truncated")
	st.Now = func() time.Time { return t0.Add(9 * time.Hour) }
	third, err := st.Publish(ctx, bundle(t, "third", t0.Add(2*time.Minute)), PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f.objects[third.Key] = []byte("truncated")
	if err := e.Refresh(ctx); err == nil {
		t.Fatal("refresh over a corrupt bundle succeeded")
	}
	after, _ := e.Snapshot()
	if e.Check("npm", "second", "1.5.0") != fst.VerdictVulnerable || !after.VerifiedAt.Equal(before.VerifiedAt) || !after.CheckedAt.Equal(before.CheckedAt) {
		t.Fatalf("engine state moved on a failed refresh: before %+v after %+v", before, after)
	}
}

// A bundle that downloads intact but fails to load must be retried, not
// remembered as "already have it".
func TestSourceRetriesABundleThatFailedToLoad(t *testing.T) {
	ctx := context.Background()
	st, f := newStore()
	if _, err := st.Publish(ctx, bundle(t, "first", t0), PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	src := &Source{Store: st}
	e := openEngine(t, src)

	// Publish a pointer to bytes that pass the sha256 check but aren't a
	// bundle (as an older consumer would see a newer format).
	junk := []byte("valid bytes, not a bundle")
	p, etag, _ := st.Current(ctx)
	sum := fmt.Sprintf("%x", sha256Sum(junk))
	p.Key, p.Sha256, p.Size = "fastvuln/v3/bundles/"+sum+".tar", sum, int64(len(junk))
	f.objects[p.Key] = junk
	if err := st.putPointer(ctx, p, etag); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := e.Refresh(ctx); err == nil {
			t.Fatalf("refresh %d: loaded junk, or answered not-modified for a bundle never loaded", i)
		}
	}
}

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }

func TestPointerFormatCompatibility(t *testing.T) {
	ctx := context.Background()
	st, f := newStore()
	if _, err := st.Publish(ctx, bundle(t, "a", t0), PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	key := "fastvuln/v3/current.json"
	orig := f.objects[key]
	f.objects[key] = bytes.Replace(orig, []byte(`"format_version": 1`), []byte(`"format_version": 2`), 1)
	if _, _, err := st.Current(ctx); err == nil {
		t.Error("a newer pointer format was accepted")
	}
	f.objects[key] = bytes.Replace(orig, []byte(`"format_version": 1`), []byte(`"format_version": 0`), 1)
	if _, _, err := st.Current(ctx); err == nil {
		t.Error("format_version 0 accepted")
	}
}
