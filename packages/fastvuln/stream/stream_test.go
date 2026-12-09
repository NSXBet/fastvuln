package stream_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/streamtest"
)

// memBackend is an in-memory stream with exact conditional semantics.
type memBackend struct {
	mu      sync.Mutex
	pointer []byte
	version int
	blobs   map[string][]byte
	gets    int
	// beforePut runs inside PutPointer before the precondition check, so a
	// test can slip a concurrent write in between a publisher's read and write.
	beforePut func()
}

func newMem() *memBackend { return &memBackend{blobs: map[string][]byte{}} }

func (m *memBackend) String() string { return "mem" }

func (m *memBackend) GetPointer(_ context.Context, ifNoneMatch string) ([]byte, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pointer == nil {
		return nil, "", stream.ErrNoPointer
	}
	v := strconv.Itoa(m.version)
	if ifNoneMatch == v {
		return nil, "", stream.ErrNotModified
	}
	return append([]byte(nil), m.pointer...), v, nil
}

func (m *memBackend) PutPointer(_ context.Context, body []byte, _ *stream.Pointer, version string) error {
	if hook := m.beforePut; hook != nil {
		m.beforePut = nil
		hook()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := ""
	if m.pointer != nil {
		cur = strconv.Itoa(m.version)
	}
	if cur != version {
		return stream.ErrConcurrentPublish
	}
	m.pointer = append([]byte(nil), body...)
	m.version++
	return nil
}

func (m *memBackend) PutBlob(_ context.Context, sha string, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.blobs[sha]; !ok {
		m.blobs[sha] = append([]byte(nil), b...)
	}
	return nil
}

func (m *memBackend) HasBlob(_ context.Context, sha string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.blobs[sha]
	return ok, nil
}

func (m *memBackend) GetBlob(_ context.Context, sha string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gets++
	b, ok := m.blobs[sha]
	if !ok {
		return nil, fmt.Errorf("mem: no blob %s", sha)
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (m *memBackend) setPointerBytes(b []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pointer = b
	m.version++
}

func TestConformance(t *testing.T) {
	streamtest.Run(t, func(*testing.T) stream.Backend { return newMem() })
}

var t0 = streamtest.T0

func bundle(t *testing.T, pkg string, cursor time.Time) []byte {
	return streamtest.Bundle(t, pkg, cursor)
}

func newStore() (*stream.Store, *memBackend) {
	m := newMem()
	return &stream.Store{Backend: m, Now: func() time.Time { return t0.Add(time.Hour) }}, m
}

func sha256Hex(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// file returns the entry of p at path.
func file(t *testing.T, p *stream.Pointer, path string) *stream.File {
	t.Helper()
	for i := range p.Files {
		if p.Files[i].Path == path {
			return &p.Files[i]
		}
	}
	t.Fatalf("pointer has no %s", path)
	return nil
}

// storeBlob compresses data into the backend and returns its descriptor.
func storeBlob(t *testing.T, m *memBackend, data []byte) *stream.Blob {
	t.Helper()
	z, err := stream.Compress(data)
	if err != nil {
		t.Fatal(err)
	}
	sha := sha256Hex(z)
	m.blobs[sha] = z
	return &stream.Blob{Sha256: sha, Size: int64(len(z)), Encoding: stream.EncodingZstd}
}

func TestPublishRefusesInvalidBundle(t *testing.T) {
	st, m := newStore()
	if _, err := st.Publish(context.Background(), []byte("not a tar"), stream.PublishOptions{}); err == nil {
		t.Fatal("published garbage")
	}
	if len(m.blobs) != 0 || m.pointer != nil {
		t.Fatal("wrote objects for a rejected bundle")
	}
}

func TestPublishRefusesLocalFeed(t *testing.T) {
	manifest, shards, err := fst.UnpackBundleForUpdate(bytes.NewReader(bundle(t, "a", t0)))
	if err != nil {
		t.Fatal(err)
	}
	manifest.Source = "fake-feed"
	var local bytes.Buffer
	if err := fst.PackBundleFromResults(&local, manifest, shards); err != nil {
		t.Fatal(err)
	}
	st, m := newStore()
	_, err = st.Publish(t.Context(), local.Bytes(), stream.PublishOptions{Force: true})
	if err == nil || !strings.Contains(err.Error(), "not approved for redistribution") {
		t.Fatalf("publish local feed: %v", err)
	}
	if len(m.blobs) != 0 || m.pointer != nil {
		t.Fatal("wrote objects for a local-only feed")
	}
}

func TestPublishRefusesDroppedShard(t *testing.T) {
	ctx := context.Background()
	st, _ := newStore()
	if _, err := st.Publish(ctx, bundle(t, "a", t0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	// Pretend the live bundle also carries PyPI.
	p, version, _ := st.Current(ctx)
	p.Shards = append(p.Shards, "PyPI")
	if err := st.PutPointer(ctx, p, version); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Publish(ctx, bundle(t, "b", t0.Add(time.Hour)), stream.PublishOptions{}); !errors.Is(err, stream.ErrRegression) {
		t.Fatalf("dropped shard: err = %v, want ErrRegression", err)
	}
}

func TestPublishLosesRaceCleanly(t *testing.T) {
	ctx := context.Background()
	st, m := newStore()
	if _, err := st.Publish(ctx, bundle(t, "a", t0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	// Another publisher lands between our read of the pointer and our write.
	other := bundle(t, "other", t0.Add(2*time.Minute))
	m.beforePut = func() {
		if _, err := (&stream.Store{Backend: m}).Publish(ctx, other, stream.PublishOptions{}); err != nil {
			t.Errorf("concurrent publish: %v", err)
		}
	}
	if _, err := st.Publish(ctx, bundle(t, "mine", t0.Add(time.Minute)), stream.PublishOptions{}); !errors.Is(err, stream.ErrConcurrentPublish) {
		t.Fatalf("err = %v, want ErrConcurrentPublish", err)
	}
	p, _, _ := st.Current(ctx)
	if !p.Cursors["npm"].Equal(t0.Add(2 * time.Minute)) {
		t.Fatalf("live pointer = %+v, want the other publisher's", p)
	}
}

// A blob the live pointer names can disappear under it: an S3 lifecycle rule,
// a registry garbage collection. The next publish stores it again instead of
// pointing at it, so the stream heals; and Force reuses no blob at all.
func TestPublishDoesNotReuseAMissingBlob(t *testing.T) {
	ctx := context.Background()
	base := bundle(t, "lodash", t0)
	delta := streamtest.Delta(t, base, "left-pad", t0.Add(time.Minute))
	for _, tc := range []struct {
		name   string
		remove string // the file whose blob disappears
		force  bool
		want   []string
	}{
		{"a blob that went missing", "npm/fst.bin", false, []string{"manifest.json", "npm/fst.bin", "npm/secondary.bin"}},
		{"forced", "", true, []string{
			"manifest.json", "npm/fst.bin", "npm/ranges.bin", "npm/versions.dict", "npm/advisories.dict", "npm/advisories.meta", "npm/secondary.bin",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, m := newStore()
			p1, err := st.Publish(ctx, base, stream.PublishOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if tc.remove != "" {
				delete(m.blobs, file(t, p1, tc.remove).Blob.Sha256)
			}
			var stored []string
			p2, err := st.Publish(ctx, delta, stream.PublishOptions{Force: tc.force, Stored: func(f stream.File) { stored = append(stored, f.Path) }})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(stored, tc.want) {
				t.Fatalf("stored %v, want %v", stored, tc.want)
			}
			for _, f := range p2.Files {
				if f.Blob == nil {
					continue
				}
				if _, ok := m.blobs[f.Blob.Sha256]; !ok {
					t.Fatalf("the pointer names the blob of %s, which the stream does not hold", f.Path)
				}
			}
			if _, got, err := st.Download(ctx); err != nil || !bytes.Equal(got, delta) {
				t.Fatalf("Download after the publish: %v", err)
			}
		})
	}
}

// A publisher that compresses with another encoder (PublishOptions.Compress)
// cannot publish a blob its consumers would refuse.
func TestPublishChecksWhatTheEncoderReturns(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		compress func(context.Context, []byte) ([]byte, error)
		ok       bool
	}{
		{"the built-in encoder, called from outside", func(_ context.Context, b []byte) ([]byte, error) { return stream.Compress(b) }, true},
		{"not a frame", func(_ context.Context, b []byte) ([]byte, error) { return b, nil }, false},
		{"a frame of other bytes", func(_ context.Context, b []byte) ([]byte, error) { return stream.Compress(append([]byte("x"), b...)) }, false},
		{"an error", func(context.Context, []byte) ([]byte, error) { return nil, errors.New("zstd: not found") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, m := newStore()
			b := bundle(t, "a", t0)
			_, err := st.Publish(ctx, b, stream.PublishOptions{Compress: tc.compress})
			if tc.ok != (err == nil) {
				t.Fatalf("err = %v, want success %v", err, tc.ok)
			}
			if !tc.ok {
				if len(m.blobs) != 0 || m.pointer != nil {
					t.Fatal("stored objects for a refused publish")
				}
				return
			}
			if _, got, err := st.Download(ctx); err != nil || !bytes.Equal(got, b) {
				t.Fatalf("Download: %v", err)
			}
		})
	}
}

// What a reader refuses to download, or to accept once downloaded. The
// pointer and the blobs both come from the stream: neither is trusted to
// describe the other honestly.
func TestReaderRefuses(t *testing.T) {
	ctx := context.Background()
	bomb := bytes.Repeat([]byte{0}, 8<<20)
	for _, tc := range []struct {
		name string
		// tamper changes the published pointer, the stored blobs or the store.
		tamper func(t *testing.T, st *stream.Store, m *memBackend, p *stream.Pointer)
		want   error
		// opened is how many blobs the reader may open before it refuses.
		opened int
	}{
		{"a corrupted blob", func(t *testing.T, _ *stream.Store, m *memBackend, p *stream.Pointer) {
			sha := file(t, p, "npm/fst.bin").Blob.Sha256
			b := append([]byte(nil), m.blobs[sha]...)
			b[len(b)/2] ^= 0xFF
			m.blobs[sha] = b
		}, stream.ErrIntegrity, 2},
		{"a truncated blob", func(t *testing.T, _ *stream.Store, m *memBackend, p *stream.Pointer) {
			sha := file(t, p, "npm/fst.bin").Blob.Sha256
			m.blobs[sha] = m.blobs[sha][:len(m.blobs[sha])/2]
		}, stream.ErrIntegrity, 2},
		{"a blob with bytes after its frame", func(t *testing.T, _ *stream.Store, m *memBackend, p *stream.Pointer) {
			sha := file(t, p, "npm/fst.bin").Blob.Sha256
			m.blobs[sha] = append(append([]byte(nil), m.blobs[sha]...), 0)
		}, stream.ErrIntegrity, 2},
		{"another file's blob", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			file(t, p, "npm/fst.bin").Blob = file(t, p, "npm/ranges.bin").Blob
		}, stream.ErrIntegrity, 2},
		// The pointer vouches for the blob (size and sha256 match), and the
		// blob unpacks to far more than the file is said to be.
		{"a blob that decompresses past its declared size", func(t *testing.T, _ *stream.Store, m *memBackend, p *stream.Pointer) {
			file(t, p, "npm/fst.bin").Blob = storeBlob(t, m, bomb)
		}, stream.ErrIntegrity, 2},
		{"an empty file with a hash", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			f := file(t, p, "npm/fst.bin")
			f.Size, f.Blob = 0, nil
		}, stream.ErrIntegrity, 1},
		{"a file outside its shard", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			file(t, p, "npm/fst.bin").Path = "npm/../../fst.bin"
		}, stream.ErrInvalidPointer, 0},
		{"a file outside the bundle", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			file(t, p, "npm/fst.bin").Path = "../CURRENT"
		}, stream.ErrInvalidPointer, 0},
		{"an absolute path", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			file(t, p, "npm/fst.bin").Path = "/etc/passwd"
		}, stream.ErrInvalidPointer, 0},
		{"a file no shard has", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			file(t, p, "npm/fst.bin").Path = "npm/state.json"
		}, stream.ErrInvalidPointer, 0},
		{"a file listed twice", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			file(t, p, "npm/fst.bin").Path = "npm/ranges.bin"
		}, stream.ErrInvalidPointer, 0},
		{"a blob named by a path", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			file(t, p, "npm/fst.bin").Blob.Sha256 = "../current.json"
		}, stream.ErrInvalidPointer, 0},
		{"a file with bytes and no blob", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			file(t, p, "npm/fst.bin").Blob = nil
		}, stream.ErrInvalidPointer, 0},
		{"no manifest", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			p.Files = p.Files[1:]
		}, stream.ErrInvalidPointer, 0},
		{"a manifest that is not the bundle's", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			p.Sha256 = sha256Hex([]byte("another bundle"))
		}, stream.ErrInvalidPointer, 0},
		{"an encoding this build does not read", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			file(t, p, "npm/fst.bin").Blob.Encoding = "br"
		}, stream.ErrUnsupportedFormat, 0},
		{"files larger than the limit", func(_ *testing.T, st *stream.Store, _ *memBackend, p *stream.Pointer) {
			st.MaxBundleSize = p.Size - 1
		}, stream.ErrBundleTooLarge, 0},
		{"blobs larger than the limit", func(t *testing.T, st *stream.Store, _ *memBackend, p *stream.Pointer) {
			st.MaxBundleSize = p.Size
			file(t, p, "npm/fst.bin").Blob.Size = p.Size + 1
		}, stream.ErrBundleTooLarge, 0},
		{"a file larger than the default limit", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			file(t, p, "npm/fst.bin").Size = stream.DefaultMaxBundleSize + 1
		}, stream.ErrBundleTooLarge, 0},
		{"sizes that wrap", func(t *testing.T, _ *stream.Store, _ *memBackend, p *stream.Pointer) {
			file(t, p, "npm/fst.bin").Size = 1<<63 - 1
			file(t, p, "npm/ranges.bin").Size = 1<<63 - 1
		}, stream.ErrBundleTooLarge, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, m := newStore()
			p, err := st.Publish(ctx, bundle(t, "a", t0), stream.PublishOptions{})
			if err != nil {
				t.Fatal(err)
			}
			tc.tamper(t, st, m, p)
			m.gets = 0
			if _, err := st.Fetch(ctx, p); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if m.gets > tc.opened {
				t.Fatalf("opened %d blobs before refusing, want at most %d", m.gets, tc.opened)
			}
		})
	}
}

// A blob that unpacks past its file's declared size stops there: what
// reaches the disk is bounded by the pointer, not by the blob.
func TestReaderStopsADecompressionBomb(t *testing.T) {
	ctx := context.Background()
	st, m := newStore()
	p, err := st.Publish(ctx, bundle(t, "a", t0), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f := file(t, p, "npm/fst.bin")
	f.Blob = storeBlob(t, m, bytes.Repeat([]byte{0}, 64<<20))
	if f.Blob.Size > 1<<20 {
		t.Fatalf("the bomb is %d bytes stored: not a bomb", f.Blob.Size)
	}
	r, err := st.Reader(p)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := r.File(ctx, "npm/fst.bin", &out); !errors.Is(err, stream.ErrIntegrity) {
		t.Fatalf("err = %v, want ErrIntegrity", err)
	}
	if int64(out.Len()) > f.Size+1 {
		t.Fatalf("wrote %d bytes of a file declared as %d", out.Len(), f.Size)
	}
}

// padded serves one blob followed by more bytes than it declares, and counts
// what is read of it.
type padded struct {
	stream.Backend
	sha  string
	pad  int64
	read int64
}

func (b *padded) GetBlob(ctx context.Context, sha string) (io.ReadCloser, error) {
	rc, err := b.Backend.GetBlob(ctx, sha)
	if err != nil || sha != b.sha {
		return rc, err
	}
	return &countedBody{Reader: io.MultiReader(rc, io.LimitReader(zeros{}, b.pad)), Closer: rc, n: &b.read}, nil
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

type countedBody struct {
	io.Reader
	io.Closer
	n *int64
}

func (c *countedBody) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	*c.n += int64(n)
	return n, err
}

// A stream that sends more stored bytes than the pointer declares for a blob
// is cut off there: what a sync downloads is bounded by the pointer too.
func TestReaderStopsAtTheStoredSize(t *testing.T) {
	ctx := context.Background()
	st, m := newStore()
	p, err := st.Publish(ctx, bundle(t, "a", t0), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f := file(t, p, "npm/fst.bin")
	slow := &padded{Backend: m, sha: f.Blob.Sha256, pad: 64 << 20}
	r, err := (&stream.Store{Backend: slow}).Reader(p)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := r.File(ctx, "npm/fst.bin", &out); !errors.Is(err, stream.ErrIntegrity) {
		t.Fatalf("err = %v, want ErrIntegrity", err)
	}
	// One byte past the declared size is how the reader learns there is more.
	if slow.read > f.Blob.Size+1 {
		t.Fatalf("read %d stored bytes of a blob declared as %d", slow.read, f.Blob.Size)
	}
	if r.Bytes() > f.Blob.Size+1 {
		t.Fatalf("the reader reports %d bytes downloaded of a blob declared as %d", r.Bytes(), f.Blob.Size)
	}
}

func openEngine(t *testing.T, src *stream.Source) *fst.Engine {
	t.Helper()
	e, err := fst.Open(context.Background(), fst.Config{Shards: []string{"npm"}, RefreshInterval: time.Hour}, src)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// A pointer whose bundle bytes are corrupt: refresh fails, the engine keeps
// serving what it had, and the verified_at it reports is still the loaded
// bundle's, not the broken one's.
func TestSourceKeepsServingThroughACorruptBundle(t *testing.T) {
	ctx := context.Background()
	st, m := newStore()
	if _, err := st.Publish(ctx, bundle(t, "second", t0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	e := openEngine(t, &stream.Source{Store: st})
	before, _ := e.Snapshot()
	st.Now = func() time.Time { return t0.Add(9 * time.Hour) }
	third, err := st.Publish(ctx, bundle(t, "third", t0.Add(2*time.Minute)), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	m.blobs[file(t, third, "npm/ranges.bin").Blob.Sha256] = []byte("truncated")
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
	st, m := newStore()
	if _, err := st.Publish(ctx, bundle(t, "first", t0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	e := openEngine(t, &stream.Source{Store: st})

	// Point at a manifest that passes the sha256 check but isn't one this
	// build loads (as an older consumer would see a newer bundle format).
	junk := []byte(`{"format_version": 99}`)
	p, version, _ := st.Current(ctx)
	p.Sha256 = sha256Hex(junk)
	p.Files[0] = stream.File{Path: "manifest.json", Sha256: p.Sha256, Size: int64(len(junk)), Blob: storeBlob(t, m, junk)}
	if err := st.PutPointer(ctx, p, version); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := e.Refresh(ctx); err == nil {
			t.Fatalf("refresh %d: loaded junk, or answered not-modified for a bundle never loaded", i)
		}
	}
}

// Format changes fail with an error that says which side to update: a build
// older than the stream, and a stream older than the build.
func TestPointerFormatCompatibility(t *testing.T) {
	ctx := context.Background()
	st, m := newStore()
	b := bundle(t, "a", t0)
	if _, err := st.Publish(ctx, b, stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	orig := append([]byte(nil), m.pointer...)
	if !bytes.Contains(orig, []byte(`"format_version": 2`)) {
		t.Fatalf("published pointer is not format 2: %s", orig)
	}
	m.setPointerBytes(bytes.Replace(orig, []byte(`"format_version": 2`), []byte(`"format_version": 3`), 1))
	if _, _, err := st.Current(ctx); !errors.Is(err, stream.ErrUnsupportedFormat) {
		t.Errorf("a newer pointer format: %v, want ErrUnsupportedFormat", err)
	}
	m.setPointerBytes(bytes.Replace(orig, []byte(`"format_version": 2`), []byte(`"format_version": 0`), 1))
	if _, _, err := st.Current(ctx); err == nil || errors.Is(err, stream.ErrUnsupportedFormat) {
		t.Errorf("format_version 0: %v, want a plain error", err)
	}

	// A stream still in format 1 (one tar per bundle), as a build before this
	// one published it.
	v1, err := json.Marshal(map[string]any{
		"format_version": 1, "key": "bundles/abc.tar", "sha256": sha256Hex(b), "size": len(b),
		"built_at": t0, "shards": []string{"npm"}, "cursors": map[string]time.Time{"npm": t0},
		"published_at": t0, "verified_at": t0,
	})
	if err != nil {
		t.Fatal(err)
	}
	m.setPointerBytes(v1)
	p, _, err := st.Current(ctx)
	if err != nil {
		t.Fatalf("a publisher must still read a format 1 pointer, to replace it: %v", err)
	}
	if _, err := st.Fetch(ctx, p); !errors.Is(err, stream.ErrOutdatedStream) {
		t.Errorf("download from a format 1 stream: %v, want ErrOutdatedStream", err)
	}
	if _, _, err := st.Download(ctx); !errors.Is(err, stream.ErrOutdatedStream) {
		t.Errorf("Download from a format 1 stream: %v, want ErrOutdatedStream", err)
	}
	if _, err := st.Verified(ctx, p.Sha256); !errors.Is(err, stream.ErrOutdatedStream) {
		t.Errorf("Verified on a format 1 stream: %v, want ErrOutdatedStream", err)
	}
	if !bytes.Equal(m.pointer, v1) {
		t.Fatal("a refused operation rewrote the format 1 pointer")
	}
	// Publishing replaces it, with the regression check still applied.
	if _, err := st.Publish(ctx, bundle(t, "older", t0.Add(-time.Hour)), stream.PublishOptions{}); !errors.Is(err, stream.ErrRegression) {
		t.Errorf("an older bundle over a format 1 stream: %v, want ErrRegression", err)
	}
	if _, err := st.Publish(ctx, b, stream.PublishOptions{}); err != nil {
		t.Fatalf("publish over a format 1 stream: %v", err)
	}
	if _, got, err := st.Download(ctx); err != nil || !bytes.Equal(got, b) {
		t.Fatalf("Download after the stream moved to format 2: %v", err)
	}
}

func TestPublishRefusesUnmarkedOSVShard(t *testing.T) {
	for _, source := range []string{"", "osv"} {
		t.Run("source="+source, func(t *testing.T) {
			d, err := fst.BuildShardFromRanges("npm", []fst.ExtractedRange{{Pkg: "fixture", Adv: "FIX"}})
			if err != nil {
				t.Fatal(err)
			}
			var local bytes.Buffer
			m := &fst.Manifest{Source: source, Shards: []string{"npm"}}
			if err := fst.PackBundleFromResults(&local, m, []*fst.BuildShardResult{{Shard: "npm", Data: d}}); err != nil {
				t.Fatal(err)
			}
			st, backend := newStore()
			if _, err := st.Publish(t.Context(), local.Bytes(), stream.PublishOptions{Force: true}); err == nil {
				t.Fatal("published a shard without OSV build provenance")
			}
			if len(backend.blobs) != 0 || backend.pointer != nil {
				t.Fatal("wrote objects for an unmarked shard")
			}
		})
	}
}

func TestPublishRefusesMixedShardProvenance(t *testing.T) {
	m, shards, err := fst.UnpackBundleForUpdate(bytes.NewReader(bundle(t, "osv-fixture", t0)))
	if err != nil {
		t.Fatal(err)
	}
	d, err := fst.BuildShardFromRanges("PyPI", []fst.ExtractedRange{{Pkg: "local-fixture", Adv: "FIX"}})
	if err != nil {
		t.Fatal(err)
	}
	m.Shards = append(m.Shards, "PyPI")
	shards = append(shards, &fst.BuildShardResult{Shard: "PyPI", Data: d})
	var hybrid bytes.Buffer
	if err := fst.PackBundleFromResults(&hybrid, m, shards); err != nil {
		t.Fatal(err)
	}
	st, backend := newStore()
	if _, err := st.Publish(t.Context(), hybrid.Bytes(), stream.PublishOptions{}); err == nil || !strings.Contains(err.Error(), `shard "PyPI" lacks OSV build provenance`) {
		t.Fatalf("publish mixed bundle: %v", err)
	}
	if len(backend.blobs) != 0 || backend.pointer != nil {
		t.Fatal("wrote objects for a mixed bundle")
	}
}

func TestPublishRefusesBlankSourceOnMarkedShards(t *testing.T) {
	m, shards, err := fst.UnpackBundleForUpdate(bytes.NewReader(bundle(t, "osv-fixture", t0)))
	if err != nil {
		t.Fatal(err)
	}
	m.Source = ""
	var unnamed bytes.Buffer
	if err := fst.PackBundleFromResults(&unnamed, m, shards); err != nil {
		t.Fatal(err)
	}
	st, backend := newStore()
	if _, err := st.Publish(t.Context(), unnamed.Bytes(), stream.PublishOptions{}); err == nil || !strings.Contains(err.Error(), "not approved for redistribution") {
		t.Fatalf("publish unnamed bundle: %v", err)
	}
	if len(backend.blobs) != 0 || backend.pointer != nil {
		t.Fatal("wrote objects for an unnamed bundle")
	}
}
