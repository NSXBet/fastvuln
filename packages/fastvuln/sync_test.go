package fastvuln_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fixture"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
	"github.com/klauspost/compress/zstd"
)

// memStream is a bundle stream in memory that counts what a consumer asks.
type memStream struct {
	pointer []byte
	version int
	blobs   map[string][]byte
	polls   int
	notMod  int
	// downloads lists the sha256 of every blob a consumer opened, and bytes
	// counts what it read from them.
	downloads []string
	bytes     int64
	failGet   error
	// failBlob, if set, makes opening that blob fail.
	failBlob string
}

func (m *memStream) GetPointer(_ context.Context, ifNoneMatch string) ([]byte, string, error) {
	m.polls++
	if m.failGet != nil {
		return nil, "", m.failGet
	}
	if m.pointer == nil {
		return nil, "", stream.ErrNoPointer
	}
	v := fmt.Sprintf("v%d", m.version)
	if ifNoneMatch == v {
		m.notMod++
		return nil, "", stream.ErrNotModified
	}
	return m.pointer, v, nil
}

func (m *memStream) PutPointer(_ context.Context, body []byte, _ *stream.Pointer, version string) error {
	if cur := fmt.Sprintf("v%d", m.version); m.pointer != nil && version != cur {
		return stream.ErrConcurrentPublish
	}
	m.pointer = body
	m.version++
	return nil
}

func (m *memStream) PutBlob(_ context.Context, sha string, b []byte) error {
	if m.blobs == nil {
		m.blobs = map[string][]byte{}
	}
	m.blobs[sha] = b
	return nil
}

func (m *memStream) HasBlob(_ context.Context, sha string) (bool, error) {
	_, ok := m.blobs[sha]
	return ok, nil
}

func (m *memStream) GetBlob(_ context.Context, sha string) (io.ReadCloser, error) {
	if sha == m.failBlob {
		return nil, fmt.Errorf("mem: blob %s: 503 service unavailable", sha)
	}
	m.downloads = append(m.downloads, sha)
	return &countedBlob{Reader: bytes.NewReader(m.blobs[sha]), m: m}, nil
}

type countedBlob struct {
	*bytes.Reader
	m *memStream
}

func (b *countedBlob) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.m.bytes += int64(n)
	return n, err
}

func (*countedBlob) Close() error { return nil }

func (m *memStream) String() string { return "mem://stream" }

var s0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func TestSyncRejectsNonOSVManifest(t *testing.T) {
	ctx := t.Context()
	mem := &memStream{}
	clock := func() time.Time { return s0 }
	store := &stream.Store{Backend: mem, Now: clock}
	bundle := fixture.MalwareBundle("stream-fixture", s0)
	if _, err := store.Publish(ctx, bundle, stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	m, _, err := fst.SplitBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	m.Source = fastvuln.AikidoName
	manifest, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	encoder, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer encoder.Close()
	blob := encoder.EncodeAll(manifest, nil)
	digest := fmt.Sprintf("%x", sha256.Sum256(blob))
	mem.blobs[digest] = blob
	p, version, err := store.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p.Sha256 = fmt.Sprintf("%x", sha256.Sum256(manifest))
	p.Size += int64(len(manifest)) - p.Files[0].Size
	p.Files[0] = stream.File{Path: fst.ManifestPath, Sha256: p.Sha256, Size: int64(len(manifest)),
		Blob: &stream.Blob{Sha256: digest, Size: int64(len(blob)), Encoding: stream.EncodingZstd}}
	if err := store.PutPointer(ctx, p, version); err != nil {
		t.Fatal(err)
	}
	for _, replace := range []bool{false, true} {
		db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir(), Now: clock})
		if err != nil {
			t.Fatal(err)
		}
		mem.downloads = nil
		_, err = db.Sync(ctx, fastvuln.SyncOptions{Store: store, ReplaceSource: replace})
		if err == nil || !strings.Contains(err.Error(), "not OSV") {
			t.Errorf("replace=%v: expected non-OSV rejection, got %v", replace, err)
		}
		if len(mem.downloads) != 1 || mem.downloads[0] != digest {
			t.Errorf("replace=%v: downloaded shards before checking source", replace)
		}
		if _, err := db.State(); !errors.Is(err, localdb.ErrMissing) {
			t.Errorf("replace=%v: installed a non-OSV database: %v", replace, err)
		}
	}
}

func TestSync(t *testing.T) {
	ctx := context.Background()
	mem := &memStream{}
	now := s0
	clock := func() time.Time { return now }
	st := &stream.Store{Backend: mem, Now: clock}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	opts := fastvuln.SyncOptions{Store: st, MinInterval: fastvuln.DefaultMinInterval}
	sync := func() (*fastvuln.SyncResult, error) { return db.Sync(ctx, opts) }

	// Nothing published yet: an error, and no local database.
	if _, err := sync(); !errors.Is(err, stream.ErrNoPointer) {
		t.Fatalf("empty stream: %v", err)
	}
	if _, err := db.State(); !errors.Is(err, localdb.ErrMissing) {
		t.Fatalf("state after failed sync: %v", err)
	}

	p1, err := st.Publish(ctx, fixture.MalwareBundle("one", s0), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := sync()
	if err != nil || res.Outcome != fastvuln.SyncInstalled || res.State.BundleSha256 != p1.Sha256 || !res.State.VerifiedAt.Equal(p1.VerifiedAt) || res.State.Origin != "mem://stream" {
		t.Fatalf("first sync: %+v %v", res, err)
	}

	// Within DefaultMinInterval: no network at all.
	now = now.Add(30 * time.Minute)
	polls := mem.polls
	if res, err := sync(); err != nil || res.Outcome != fastvuln.SyncSkipped || mem.polls != polls {
		t.Fatalf("recent sync: %+v %v, polls %d -> %d", res, err, polls, mem.polls)
	}

	// After the interval, an unchanged pointer is a conditional read only.
	now = now.Add(time.Hour)
	if res, err := sync(); err != nil || res.Outcome != fastvuln.SyncUnchanged || mem.notMod != 1 || !res.State.CheckedAt.Equal(now) {
		t.Fatalf("unchanged: %+v %v", res, err)
	}

	// The publisher vouches for the same bundle: verified_at moves, no download.
	st.Now = func() time.Time { return s0.Add(3 * time.Hour) }
	if _, err := st.Verified(ctx, p1.Sha256); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	downloads := len(mem.downloads)
	if res, err := sync(); err != nil || res.Outcome != fastvuln.SyncVerified || len(mem.downloads) != downloads || res.Bytes != 0 || !res.State.VerifiedAt.Equal(s0.Add(3*time.Hour)) {
		t.Fatalf("verified: %+v %v", res, err)
	}

	// A new bundle is downloaded and served.
	p2, err := st.Publish(ctx, fixture.MalwareBundle("two", s0.Add(time.Hour)), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	if res, err := sync(); err != nil || res.Outcome != fastvuln.SyncInstalled || res.State.BundleSha256 != p2.Sha256 {
		t.Fatalf("new bundle: %+v %v", res, err)
	}
	e, err := db.Engine()
	if err != nil {
		t.Fatal(err)
	}
	if e.Check("npm", "two", "1.0.0") != vulndb.VerdictVulnerable {
		t.Fatal("new bundle not served")
	}
	_ = e.Close()

	// The origin failing keeps the database.
	mem.failGet = errors.New("429 too many requests")
	now = now.Add(2 * time.Hour)
	if _, err := sync(); err == nil {
		t.Fatal("failing origin: no error")
	}
	if kept, err := db.State(); err != nil || kept.BundleSha256 != p2.Sha256 || !kept.FailedAt.Equal(now) || kept.LastError == "" {
		t.Fatalf("failing origin: state %+v %v", kept, err)
	}
	// Right after a failure, Sync backs off without reaching the origin.
	now = now.Add(time.Minute)
	polls = mem.polls
	if _, err := sync(); !errors.Is(err, fastvuln.ErrSyncBackoff) || mem.polls != polls {
		t.Fatalf("after a failure: %v, polls %d -> %d", err, polls, mem.polls)
	}
	mem.failGet = nil
	// Once the backoff passes it tries again, and success clears the failure.
	now = now.Add(fastvuln.SyncFailureBackoff)
	if res, err := sync(); err != nil || !res.State.FailedAt.IsZero() || res.State.LastError != "" {
		t.Fatalf("after the backoff: %+v %v", res, err)
	}

	// Force downloads even an unchanged bundle, and all of it: every stored
	// file, not only what the database lacks.
	downloads = len(mem.downloads)
	stored := 0
	for _, f := range p2.Files {
		if f.Blob != nil {
			stored++
		}
	}
	if res, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st, Force: true}); err != nil || res.Outcome != fastvuln.SyncInstalled ||
		len(mem.downloads) != downloads+stored || res.Files != stored || res.Reused != 0 {
		t.Fatalf("force: %+v %v, %d blobs opened, want %d", res, err, len(mem.downloads)-downloads, stored)
	}
}

func TestSyncNonpositiveIntervalAlwaysPolls(t *testing.T) {
	ctx := context.Background()
	mem := &memStream{}
	clock := func() time.Time { return s0 }
	st := &stream.Store{Backend: mem, Now: clock}
	root := t.TempDir()
	local, err := localdb.Open(root, fastvuln.DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: root, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Publish(ctx, fixture.MalwareBundle("known", s0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st}); err != nil {
		t.Fatal(err)
	}
	for _, interval := range []time.Duration{0, -time.Second} {
		if _, err := local.Update(func(s *localdb.State) {
			s.CheckedAt, s.FailedAt = s0.Add(time.Hour), s0.Add(time.Hour)
		}); err != nil {
			t.Fatal(err)
		}
		polls := mem.polls
		res, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st, MinInterval: interval})
		if err != nil || res.Outcome != fastvuln.SyncUnchanged || mem.polls != polls+1 {
			t.Fatalf("interval %s: %+v %v, polls %d -> %d", interval, res, err, polls, mem.polls)
		}
	}
}

func TestSyncRevalidatesCachedState(t *testing.T) {
	ctx := context.Background()
	mem := &memStream{}
	clock := func() time.Time { return s0 }
	st := &stream.Store{Backend: mem, Now: clock}
	root := t.TempDir()
	local, err := localdb.Open(root, fastvuln.DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: root, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.Publish(ctx, fixture.MalwareBundle("known", s0), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st}); err != nil {
		t.Fatal(err)
	}
	// Local hashes pass verification, but the restored state makes a false
	// claim about what the origin confirmed.
	if _, err := local.Update(func(s *localdb.State) {
		s.VerifiedAt = s0.Add(time.Minute)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
	if res, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st, MinInterval: -1}); err != nil ||
		res.Outcome != fastvuln.SyncUnchanged || !res.State.VerifiedAt.After(p.VerifiedAt) {
		t.Fatalf("conditional sync: %+v %v", res, err)
	}
	downloads := len(mem.downloads)
	res, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st, Revalidate: true})
	if err != nil || res.Outcome != fastvuln.SyncInstalled || !res.State.VerifiedAt.Equal(p.VerifiedAt) {
		t.Fatalf("revalidate: %+v %v", res, err)
	}
	if mem.notMod != 1 || len(mem.downloads) != downloads+1 || res.Reused == 0 {
		t.Fatalf("revalidate must pull the manifest and reuse files: %+v", res)
	}
}

// A database synced from another origin is replaced, not trusted: its pointer
// version means nothing to this stream.
func TestSyncOtherOrigin(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	local, err := localdb.Open(root, fastvuln.DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.Install(fixture.MalwareBundle("x", s0), localdb.State{Origin: fastvuln.OSVOrigin, CheckedAt: s0}, "0ca1"); err != nil {
		t.Fatal(err)
	}
	mem := &memStream{}
	st := &stream.Store{Backend: mem, Now: func() time.Time { return s0 }}
	if _, err := st.Publish(ctx, fixture.MalwareBundle("y", s0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: root, Now: func() time.Time { return s0 }})
	if err != nil {
		t.Fatal(err)
	}
	res, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st})
	if err != nil || res.Outcome != fastvuln.SyncInstalled || res.State.Origin != "mem://stream" {
		t.Fatalf("other origin: %+v %v", res, err)
	}
}

func TestSyncBadStream(t *testing.T) {
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Sync(context.Background(), fastvuln.SyncOptions{Stream: "not a reference"}); err == nil {
		t.Fatal("bad reference: no error")
	}
}

// A canceled sync is an error that leaves the database as it was and is
// not recorded as the origin failing (no backoff).
func TestSyncCanceled(t *testing.T) {
	mem := &memStream{}
	st := &stream.Store{Backend: mem, Now: func() time.Time { return s0 }}
	if _, err := st.Publish(context.Background(), fixture.MalwareBundle("one", s0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	now := s0
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Sync(context.Background(), fastvuln.SyncOptions{Store: st}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	mem.failGet = context.Canceled
	now = now.Add(2 * time.Hour)
	if _, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st}); err == nil {
		t.Fatal("canceled sync: no error")
	}
	if cur, err := db.State(); err != nil || !cur.FailedAt.IsZero() {
		t.Fatalf("canceled sync recorded as a failure: %+v %v", cur, err)
	}
}

// A registry serving an older pointer (a fault, or a replay) does not roll
// the local database back; Force does.
func TestSyncRefusesRollback(t *testing.T) {
	ctx := context.Background()
	mem := &memStream{}
	now := s0.Add(2 * time.Hour)
	clock := func() time.Time { return now }
	st := &stream.Store{Backend: mem, Now: clock}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Publish(ctx, fixture.MalwareBundle("old", s0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	oldPointer := mem.pointer
	p2, err := st.Publish(ctx, fixture.MalwareBundle("new", s0.Add(time.Hour)), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	opts := fastvuln.SyncOptions{Store: st, MinInterval: -1}
	if _, err := db.Sync(ctx, opts); err != nil {
		t.Fatal(err)
	}

	mem.pointer = oldPointer
	mem.version++
	now = now.Add(10 * time.Minute)
	if _, err := db.Sync(ctx, opts); !errors.Is(err, fastvuln.ErrRollback) {
		t.Fatalf("older pointer: %v, want ErrRollback", err)
	}
	opts.Revalidate = true
	if _, err := db.Sync(ctx, opts); !errors.Is(err, fastvuln.ErrRollback) {
		t.Fatalf("revalidating older pointer: %v, want ErrRollback", err)
	}

	if s, _ := db.State(); s.BundleSha256 != p2.Sha256 {
		t.Fatalf("database rolled back to %s", s.BundleSha256)
	}
	res, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st, Force: true})
	if err != nil || res.Outcome != fastvuln.SyncInstalled || res.State.BundleSha256 == p2.Sha256 {
		t.Fatalf("forced: %+v %v", res, err)
	}
}

func TestSyncCacheIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no POSIX modes")
	}
	ctx := context.Background()
	mem := &memStream{}
	st := &stream.Store{Backend: mem, Now: func() time.Time { return s0 }}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir() + "/c", Now: func() time.Time { return s0 }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Publish(ctx, fixture.MalwareBundle("one", s0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{db.Dir(), filepath.Dir(db.Dir())} {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: mode %v, want 0700", d, fi.Mode().Perm())
		}
	}
}

// After a bundle format change the database on disk is in the old format:
// a sync within MinInterval must still replace it, not report it current.
func TestSyncReplacesAnOlderFormatWithinInterval(t *testing.T) {
	ctx := context.Background()
	mem := &memStream{}
	now := s0
	clock := func() time.Time { return now }
	st := &stream.Store{Backend: mem, Now: clock}
	cache := t.TempDir()
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: cache, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	opts := fastvuln.SyncOptions{Store: st, MinInterval: fastvuln.DefaultMinInterval}
	if _, err := st.Publish(ctx, fixture.MalwareBundle("one", s0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	if res, err := db.Sync(ctx, opts); err != nil || res.Outcome != fastvuln.SyncInstalled {
		t.Fatalf("first sync: %+v %v", res, err)
	}
	// Make the installed database one an older build wrote.
	n := 0
	err = filepath.WalkDir(cache, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.Name() != fst.ManifestPath {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		cur := fmt.Sprintf(`"format_version": %d`, fst.BundleFormatVersion)
		old := fmt.Sprintf(`"format_version": %d`, fst.BundleFormatVersion-1)
		if !bytes.Contains(b, []byte(cur)) {
			return nil
		}
		n++
		return os.WriteFile(path, bytes.Replace(b, []byte(cur), []byte(old), 1), 0o644)
	})
	if err != nil || n == 0 {
		t.Fatalf("rewrite manifest: %v (%d)", err, n)
	}
	now = now.Add(time.Minute)
	// While the stream fails, an unreadable database still backs off instead
	// of asking the stream on every call.
	mem.failGet = errors.New("stream down")
	if _, err := db.Sync(ctx, opts); err == nil {
		t.Fatal("sync with the stream down succeeded")
	}
	polls := mem.polls
	if _, err := db.Sync(ctx, opts); !errors.Is(err, fastvuln.ErrSyncBackoff) || mem.polls != polls {
		t.Fatalf("sync right after a failure: %v, polls %d -> %d; want ErrSyncBackoff and no poll", err, polls, mem.polls)
	}
	mem.failGet = nil
	now = now.Add(fastvuln.SyncFailureBackoff)
	if res, err := db.Sync(ctx, opts); err != nil || res.Outcome != fastvuln.SyncInstalled {
		t.Fatalf("sync over an older format: %+v %v", res, err)
	}
	if res, err := db.Sync(ctx, opts); err != nil || res.Outcome != fastvuln.SyncSkipped {
		t.Fatalf("sync right after: %+v %v", res, err)
	}
}
