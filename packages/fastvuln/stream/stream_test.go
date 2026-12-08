package stream_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strconv"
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
	bundles map[string][]byte
	// beforePut runs inside PutPointer before the precondition check, so a
	// test can slip a concurrent write in between a publisher's read and write.
	beforePut func()
}

func newMem() *memBackend { return &memBackend{bundles: map[string][]byte{}} }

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

func (m *memBackend) PutBundle(_ context.Context, sha string, b []byte) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.bundles[sha]; !ok {
		m.bundles[sha] = append([]byte(nil), b...)
	}
	return "bundles/" + sha, nil
}

func (m *memBackend) GetBundle(_ context.Context, p *stream.Pointer) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.bundles[p.Sha256]
	if !ok {
		return nil, fmt.Errorf("mem: no bundle %s", p.Sha256)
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

func TestPublishRefusesInvalidBundle(t *testing.T) {
	st, m := newStore()
	if _, err := st.Publish(context.Background(), []byte("not a tar"), stream.PublishOptions{}); err == nil {
		t.Fatal("published garbage")
	}
	if len(m.bundles) != 0 || m.pointer != nil {
		t.Fatal("wrote objects for a rejected bundle")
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

func TestDownloadDetectsTamperedBundle(t *testing.T) {
	ctx := context.Background()
	st, m := newStore()
	p, err := st.Publish(ctx, bundle(t, "a", t0), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b := append([]byte(nil), m.bundles[p.Sha256]...)
	b[100] ^= 0xFF
	m.bundles[p.Sha256] = b
	if _, _, err := st.Download(ctx); !errors.Is(err, stream.ErrIntegrity) {
		t.Fatalf("err = %v, want ErrIntegrity", err)
	}
}

// A pointer naming a bundle over MaxBundleSize is refused before the
// download: Fetch holds the whole bundle in memory.
func TestFetchRefusesOversizedBundle(t *testing.T) {
	ctx := context.Background()
	st, _ := newStore()
	p, err := st.Publish(ctx, bundle(t, "a", t0), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	st.MaxBundleSize = p.Size - 1
	if _, err := st.Fetch(ctx, p); !errors.Is(err, stream.ErrBundleTooLarge) {
		t.Fatalf("err = %v, want ErrBundleTooLarge", err)
	}
	huge := *p
	huge.Size = stream.DefaultMaxBundleSize + 1
	st.MaxBundleSize = 0
	if _, err := st.Fetch(ctx, &huge); !errors.Is(err, stream.ErrBundleTooLarge) {
		t.Fatalf("default limit: err = %v, want ErrBundleTooLarge", err)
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
	m.bundles[third.Sha256] = []byte("truncated")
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

	// Point at bytes that pass the sha256 check but aren't a bundle (as an
	// older consumer would see a newer format).
	junk := []byte("valid bytes, not a bundle")
	p, version, _ := st.Current(ctx)
	sum := fmt.Sprintf("%x", sha256.Sum256(junk))
	p.Key, p.Sha256, p.Size = "bundles/"+sum, sum, int64(len(junk))
	m.bundles[sum] = junk
	if err := st.PutPointer(ctx, p, version); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := e.Refresh(ctx); err == nil {
			t.Fatalf("refresh %d: loaded junk, or answered not-modified for a bundle never loaded", i)
		}
	}
}

func TestPointerFormatCompatibility(t *testing.T) {
	ctx := context.Background()
	st, m := newStore()
	if _, err := st.Publish(ctx, bundle(t, "a", t0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	orig := append([]byte(nil), m.pointer...)
	m.setPointerBytes(bytes.Replace(orig, []byte(`"format_version": 1`), []byte(`"format_version": 2`), 1))
	if _, _, err := st.Current(ctx); !errors.Is(err, stream.ErrUnsupportedFormat) {
		t.Errorf("a newer pointer format: %v, want ErrUnsupportedFormat", err)
	}
	m.setPointerBytes(bytes.Replace(orig, []byte(`"format_version": 1`), []byte(`"format_version": 0`), 1))
	if _, _, err := st.Current(ctx); err == nil || errors.Is(err, stream.ErrUnsupportedFormat) {
		t.Errorf("format_version 0: %v, want a plain error", err)
	}
}
