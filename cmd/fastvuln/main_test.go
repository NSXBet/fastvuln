package main

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/internal/fst"
)

// fakeOSV serves the slice of the OSV bucket layout the worker reads.
type fakeOSV struct {
	zip      []byte
	modified string
	records  map[string]string
}

func (f *fakeOSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/npm/all.zip":
		_, _ = w.Write(f.zip)
	case "/npm/modified_id.csv":
		_, _ = w.Write([]byte(f.modified))
	default:
		body, ok := f.records[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}
}

const (
	advOld = `{"id":"GHSA-old","modified":"2026-05-27T10:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`
	advNew = `{"id":"GHSA-new","modified":"2026-05-27T12:00:00.5Z","affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"5.0.0"},{"fixed":"5.0.1"}]}]}]}`
)

func zipWith(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func openEngine(t *testing.T, path string) *fst.Engine {
	t.Helper()
	e, err := fst.Open(context.Background(), fst.Config{Shards: []string{"npm"}, RefreshInterval: time.Hour}, &fst.FileBundleSource{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

func readManifest(t *testing.T, path string) *fst.Manifest {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, _, err := fst.UnpackBundleForUpdate(f)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The worker's real build-full → apply-delta path against a fake OSV bucket:
// the cursor comes from the dump (not the wall clock), a new advisory for a
// package keeps its old one, and a run with nothing new writes no bundle.
func TestBuildFullThenApplyDelta(t *testing.T) {
	osv := &fakeOSV{
		zip:      zipWith(t, map[string]string{"GHSA-old.json": advOld}),
		modified: "2026-05-27T10:00:00Z,npm/GHSA-old.json\n",
		records:  map[string]string{"/npm/GHSA-old.json": advOld, "/npm/GHSA-new.json": advNew},
	}
	srv := httptest.NewServer(osv)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	full := filepath.Join(dir, "full.tar")
	delta := filepath.Join(dir, "delta.tar")

	runBuildFull([]string{"--ecosystems=npm", "--base-url=" + srv.URL, "--out=" + full})
	if got, want := readManifest(t, full).Cursors["npm"], time.Date(2026, 5, 27, 10, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("build-full cursor = %v, want the dump's newest modified %v", got, want)
	}

	// GHSA-new lands with a fractional timestamp — the case the old string
	// comparison dropped.
	osv.modified = "2026-05-27T12:00:00.5Z,npm/GHSA-new.json\n" + osv.modified
	runApplyDelta([]string{"--ecosystems=npm", "--base-url=" + srv.URL, "--in=" + full, "--out=" + delta})

	e := openEngine(t, delta)
	if !e.IsKnownVulnerable("npm", "lodash", "4.17.20") {
		t.Error("lodash@4.17.20 (GHSA-old) lost after the GHSA-new delta")
	}
	if !e.IsKnownVulnerable("npm", "lodash", "5.0.0") {
		t.Error("lodash@5.0.0 (GHSA-new) not applied")
	}
	if got, want := readManifest(t, delta).Cursors["npm"], time.Date(2026, 5, 27, 12, 0, 0, 5e8, time.UTC); !got.Equal(want) {
		t.Fatalf("delta cursor = %v, want %v", got, want)
	}

	again := filepath.Join(dir, "again.tar")
	runApplyDelta([]string{"--ecosystems=npm", "--base-url=" + srv.URL, "--in=" + delta, "--out=" + again})
	if _, err := os.Stat(again); !os.IsNotExist(err) {
		t.Errorf("no-op delta wrote a bundle (stat err=%v)", err)
	}
}
