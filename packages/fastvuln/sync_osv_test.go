package fastvuln_test

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// SyncFromOSV against a fake OSV bucket: the dump becomes the live
// database, its freshness is when the build started, and a failing bucket
// keeps the database that was there.
func TestSyncFromOSV(t *testing.T) {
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
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail || r.URL.Path != "/npm/all.zip" {
			http.Error(w, "nope", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(buf.Bytes())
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
