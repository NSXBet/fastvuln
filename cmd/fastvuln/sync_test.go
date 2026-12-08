package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/internal/bundlestore"
	"github.com/NSXBet/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/internal/localdb"
)

// memStream is a bundle stream in memory that counts what a consumer asks.
type memStream struct {
	pointer   []byte
	version   int
	bundles   map[string][]byte
	polls     int
	notMod    int
	downloads int
	failGet   error
}

func (m *memStream) GetPointer(_ context.Context, ifNoneMatch string) ([]byte, string, error) {
	m.polls++
	if m.failGet != nil {
		return nil, "", m.failGet
	}
	if m.pointer == nil {
		return nil, "", bundlestore.ErrNoPointer
	}
	v := fmt.Sprintf("v%d", m.version)
	if ifNoneMatch == v {
		m.notMod++
		return nil, "", bundlestore.ErrNotModified
	}
	return m.pointer, v, nil
}

func (m *memStream) PutPointer(_ context.Context, body []byte, _ *bundlestore.Pointer, version string) error {
	if cur := fmt.Sprintf("v%d", m.version); m.pointer != nil && version != cur {
		return bundlestore.ErrConcurrentPublish
	}
	m.pointer = body
	m.version++
	return nil
}

func (m *memStream) PutBundle(_ context.Context, sha string, b []byte) (string, error) {
	if m.bundles == nil {
		m.bundles = map[string][]byte{}
	}
	m.bundles[sha] = b
	return "bundles/" + sha, nil
}

func (m *memStream) GetBundle(_ context.Context, p *bundlestore.Pointer) (io.ReadCloser, error) {
	m.downloads++
	return io.NopCloser(bytes.NewReader(m.bundles[p.Sha256])), nil
}

func (m *memStream) String() string { return "mem://stream" }

var s0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func syncBundle(t *testing.T, pkg string, cursor time.Time) []byte {
	t.Helper()
	data, err := fst.BuildShardFromRanges("npm", []fst.ExtractedRange{
		{Pkg: pkg, Intro: "1.0.0", Fixed: "1.0.0", Kind: fst.KindPoint, Adv: "MAL-" + pkg},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := &fst.Manifest{BuiltAt: cursor, Source: "osv", Shards: []string{"npm"}}
	m.SetCursor("npm", cursor)
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, m, []*fst.BuildShardResult{{Shard: "npm", Data: data}}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestSyncStream(t *testing.T) {
	ctx := context.Background()
	stream := &memStream{}
	now := s0
	clock := func() time.Time { return now }
	st := &bundlestore.Store{Backend: stream, Now: clock}
	db, err := localdb.Open(t.TempDir(), "osv")
	if err != nil {
		t.Fatal(err)
	}
	opts := syncOptions{MinInterval: time.Hour, Now: clock}

	// Nothing published yet: an error, and no local database.
	if _, _, err := syncStream(ctx, db, st, opts); !errors.Is(err, bundlestore.ErrNoPointer) {
		t.Fatalf("empty stream: %v", err)
	}

	p1, err := st.Publish(ctx, syncBundle(t, "one", s0), bundlestore.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out, got, err := syncStream(ctx, db, st, opts)
	if err != nil || out != syncInstalled || got.BundleSha256 != p1.Sha256 || !got.VerifiedAt.Equal(p1.VerifiedAt) || got.Origin != "mem://stream" {
		t.Fatalf("first sync: %v %+v %v", out, got, err)
	}

	// Within the interval: no network at all.
	now = now.Add(30 * time.Minute)
	polls := stream.polls
	if out, _, err := syncStream(ctx, db, st, opts); err != nil || out != syncSkipped || stream.polls != polls {
		t.Fatalf("recent sync: %v %v, polls %d -> %d", out, err, polls, stream.polls)
	}

	// After the interval, an unchanged pointer is a conditional read only.
	now = now.Add(time.Hour)
	if out, got, err := syncStream(ctx, db, st, opts); err != nil || out != syncUnchanged || stream.notMod != 1 || !got.CheckedAt.Equal(now) {
		t.Fatalf("unchanged: %v %+v %v", out, got, err)
	}

	// The publisher vouches for the same bundle: verified_at moves, no download.
	st.Now = func() time.Time { return s0.Add(3 * time.Hour) }
	if _, err := st.Verified(ctx, p1.Sha256); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	downloads := stream.downloads
	if out, got, err := syncStream(ctx, db, st, opts); err != nil || out != syncVerified || stream.downloads != downloads || !got.VerifiedAt.Equal(s0.Add(3*time.Hour)) {
		t.Fatalf("verified: %v %+v %v", out, got, err)
	}

	// A new bundle is downloaded and served.
	p2, err := st.Publish(ctx, syncBundle(t, "two", s0.Add(time.Hour)), bundlestore.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	if out, got, err := syncStream(ctx, db, st, opts); err != nil || out != syncInstalled || got.BundleSha256 != p2.Sha256 {
		t.Fatalf("new bundle: %v %+v %v", out, got, err)
	}
	e, _, err := db.Engine(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e.Check("npm", "two", "1.0.0") != fst.VerdictVulnerable {
		t.Fatal("new bundle not served")
	}
	_ = e.Close()

	// The origin failing keeps the database, and reports its state.
	stream.failGet = errors.New("429 too many requests")
	now = now.Add(2 * time.Hour)
	if _, kept, err := syncStream(ctx, db, st, opts); err == nil || kept == nil || kept.BundleSha256 != p2.Sha256 {
		t.Fatalf("failing origin: %+v %v", kept, err)
	}
	stream.failGet = nil

	// --force downloads even an unchanged bundle.
	downloads = stream.downloads
	if out, _, err := syncStream(ctx, db, st, syncOptions{Force: true, Now: clock}); err != nil || out != syncInstalled || stream.downloads != downloads+1 {
		t.Fatalf("force: %v %v", out, err)
	}
}

// A database synced from another origin is replaced, not trusted: its pointer
// version means nothing to this stream.
func TestSyncStreamOtherOrigin(t *testing.T) {
	ctx := context.Background()
	db, err := localdb.Open(t.TempDir(), "osv")
	if err != nil {
		t.Fatal(err)
	}
	b := syncBundle(t, "x", s0)
	if err := db.Install(b, localdb.State{Origin: "osv-dumps", CheckedAt: s0}, "local"); err != nil {
		t.Fatal(err)
	}
	stream := &memStream{}
	st := &bundlestore.Store{Backend: stream, Now: func() time.Time { return s0 }}
	if _, err := st.Publish(ctx, syncBundle(t, "y", s0), bundlestore.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	out, got, err := syncStream(ctx, db, st, syncOptions{MinInterval: time.Hour, Now: func() time.Time { return s0 }})
	if err != nil || out != syncInstalled || got.Origin != "mem://stream" {
		t.Fatalf("other origin: %v %+v %v", out, got, err)
	}
}
