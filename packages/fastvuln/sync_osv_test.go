package fastvuln_test

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// SyncFromOSV against a fake OSV bucket: the dump becomes the live
// database, its freshness is when the build started, and a failing bucket
// keeps the database that was there.
func TestSyncFromOSV(t *testing.T) {
	dump := osvDump(t)
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail || r.URL.Path != "/npm/all.zip" {
			http.Error(w, "nope", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(dump)
	}))
	defer srv.Close()

	now := s0
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	opts := fastvuln.OSVOptions{Ecosystems: []string{"npm"}, BaseURL: srv.URL}
	res, err := db.SyncFromOSV(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != fastvuln.SyncInstalled || res.State.Origin != fastvuln.OSVOrigin || !res.State.VerifiedAt.Equal(s0) || len(res.State.Shards) != 1 {
		t.Fatalf("state %+v", res.State)
	}
	e, err := db.Engine()
	if err != nil {
		t.Fatal(err)
	}
	if e.Check("npm", "lodash", "4.17.20") != vulndb.VerdictVulnerable || e.Check("npm", "lodash", "4.17.21") != vulndb.VerdictNotVulnerable {
		t.Fatal("database does not answer from the dump")
	}
	_ = e.Close()

	fail, now = true, now.Add(time.Hour)
	if _, err := db.SyncFromOSV(context.Background(), opts); err == nil {
		t.Fatal("failing bucket: no error")
	}
	if st, err := db.State(); err != nil || !st.VerifiedAt.Equal(s0) {
		t.Fatalf("failing bucket replaced the database: %+v %v", st, err)
	}
	if _, err := db.SyncFromOSV(context.Background(), fastvuln.OSVOptions{Ecosystems: []string{"NoSuchEcosystem"}, BaseURL: srv.URL}); err == nil {
		t.Fatal("unsupported ecosystem: no error")
	}
}

// SyncFromOSV installs under the sync lock. A stream Sync that holds it may
// have been writing its temporary directory for more than ten minutes, and
// the cleanup of an install made beside it would delete that directory.
func TestSyncFromOSVWaitsForTheSyncLock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(osvDump(t))
	}))
	defer srv.Close()
	now := s0
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	// A stream Sync in progress: it holds the lock, and its temporary
	// directory was created eleven minutes ago.
	unlock, err := (&localdb.DB{Dir: db.Dir()}).Lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	running := filepath.Join(db.Dir(), ".tmp-running")
	if err := os.Mkdir(running, 0o700); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-11 * time.Minute)
	if err := os.Chtimes(running, old, old); err != nil {
		t.Fatal(err)
	}

	// The build takes milliseconds; the rest of the timeout is spent
	// waiting for the lock, which is not released.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = db.SyncFromOSV(ctx, fastvuln.OSVOptions{Ecosystems: []string{"npm"}, BaseURL: srv.URL})
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "waiting for another sync") {
		t.Fatalf("SyncFromOSV with the lock held: %v, want it to wait for the lock", err)
	}
	if _, err := os.Stat(running); err != nil {
		t.Fatalf("the running sync's temporary directory: %v", err)
	}
	if _, err := db.State(); !errors.Is(err, localdb.ErrMissing) {
		t.Fatalf("installed while another sync held the lock: %v", err)
	}
}

// osvDump is an OSV ecosystem dump with one npm advisory.
func osvDump(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("GHSA-1.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`{"id":"GHSA-1","modified":"2026-11-30T10:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
