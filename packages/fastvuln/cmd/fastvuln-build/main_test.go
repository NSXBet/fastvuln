package main

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
)

// fakeOSV serves the slice of the OSV bucket layout the worker reads; zip and
// modified are npm's, extra holds any other path (other shards, records).
type fakeOSV struct {
	zip      []byte
	modified string
	records  map[string]string
	extra    map[string][]byte
}

func (f *fakeOSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/npm/all.zip":
		_, _ = w.Write(f.zip)
	case "/npm/modified_id.csv":
		_, _ = w.Write([]byte(f.modified))
	default:
		if b, ok := f.extra[r.URL.Path]; ok {
			_, _ = w.Write(b)
			return
		}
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

// apply-delta with no --ecosystems must update every shard in the bundle. It
// used to default to npm, so a bundle also carrying PyPI was republished with
// a PyPI shard that never saw another advisory.
func TestApplyDeltaUpdatesEveryBundleShard(t *testing.T) {
	const pyOld = `{"id":"PY-old","modified":"2026-05-27T10:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"django"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0"}]}]}]}`
	const pyNew = `{"id":"PY-new","modified":"2026-05-27T12:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"django"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"4.0"},{"fixed":"4.2"}]}]}]}`
	osv := &fakeOSV{
		zip:      zipWith(t, map[string]string{"GHSA-old.json": advOld}),
		modified: "2026-05-27T10:00:00Z,npm/GHSA-old.json\n",
		records:  map[string]string{"/PyPI/PY-new.json": pyNew},
		extra: map[string][]byte{
			"/PyPI/all.zip":         zipWith(t, map[string]string{"PY-old.json": pyOld}),
			"/PyPI/modified_id.csv": []byte("2026-05-27T12:00:00Z,PyPI/PY-new.json\n2026-05-27T10:00:00Z,PyPI/PY-old.json\n"),
		},
	}
	srv := httptest.NewServer(osv)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	full := filepath.Join(dir, "full.tar")
	delta := filepath.Join(dir, "delta.tar")

	runBuildFull([]string{"--ecosystems=npm,PyPI", "--base-url=" + srv.URL, "--out=" + full})
	runApplyDelta([]string{"--base-url=" + srv.URL, "--in=" + full, "--out=" + delta})

	e, err := fst.Open(context.Background(), fst.Config{Shards: []string{"npm", "PyPI"}, RefreshInterval: time.Hour}, &fst.FileBundleSource{Path: delta})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	if got := e.Check("PyPI", "django", "4.1"); got != fst.VerdictVulnerable {
		t.Errorf("django@4.1 = %v after the PyPI delta, want vulnerable", got)
	}
	if got := e.Check("PyPI", "django", "2.2"); got != fst.VerdictVulnerable {
		t.Errorf("django@2.2 = %v, want vulnerable (base advisory kept)", got)
	}
}

// A chain that applied every delta has no drift against a fresh full build; a
// chain that lost an advisory (what the old per-package delta replace did)
// is reported.
func TestDriftDetectsALostAdvisory(t *testing.T) {
	osv := &fakeOSV{
		zip:      zipWith(t, map[string]string{"GHSA-old.json": advOld}),
		modified: "2026-05-27T12:00:00.5Z,npm/GHSA-new.json\n2026-05-27T10:00:00Z,npm/GHSA-old.json\n",
		records:  map[string]string{"/npm/GHSA-old.json": advOld, "/npm/GHSA-new.json": advNew},
	}
	srv := httptest.NewServer(osv)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	base, chain, full := filepath.Join(dir, "base.tar"), filepath.Join(dir, "chain.tar"), filepath.Join(dir, "full.tar")

	runBuildFull([]string{"--ecosystems=npm", "--base-url=" + srv.URL, "--out=" + base})
	runApplyDelta([]string{"--base-url=" + srv.URL, "--in=" + base, "--out=" + chain})
	osv.zip = zipWith(t, map[string]string{"GHSA-old.json": advOld, "GHSA-new.json": advNew})
	runBuildFull([]string{"--ecosystems=npm", "--base-url=" + srv.URL, "--out=" + full})

	var out bytes.Buffer
	if n, err := driftReport(context.Background(), full, chain, srv.URL, &out); err != nil || n != 0 {
		t.Fatalf("healthy chain: drift=%d err=%v\n%s", n, err, out.String())
	}

	// A chain at the latest cursor that nonetheless lacks GHSA-old.
	data, err := fst.BuildShardFromRanges("npm", []fst.ExtractedRange{
		{Pkg: "lodash", Intro: "5.0.0", Fixed: "5.0.1", Kind: fst.KindFixedExclusive, Adv: "GHSA-new"},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := &fst.Manifest{Shards: []string{"npm"}}
	m.SetCursor("npm", time.Date(2026, 5, 27, 12, 0, 0, 5e8, time.UTC))
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, m, []*fst.BuildShardResult{{Shard: "npm", Data: data}}); err != nil {
		t.Fatal(err)
	}
	lossy := filepath.Join(dir, "lossy.tar")
	if err := os.WriteFile(lossy, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	n, err := driftReport(context.Background(), full, lossy, srv.URL, &out)
	if err != nil || n != 1 || !strings.Contains(out.String(), "GHSA-old: missing from the chain") {
		t.Fatalf("lossy chain: drift=%d err=%v\n%s", n, err, out.String())
	}
}

func TestCheckShrinkRefusesMassRemoval(t *testing.T) {
	var rs []fst.ExtractedRange
	var ids []string
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("ADV-%d", i)
		ids = append(ids, id)
		rs = append(rs, fst.ExtractedRange{Pkg: fmt.Sprintf("p%d", i), Intro: "1.0.0", Fixed: "2.0.0", Kind: fst.KindFixedExclusive, Adv: id})
	}
	data, err := fst.BuildShardFromRanges("npm", rs)
	if err != nil {
		t.Fatal(err)
	}
	before := &fst.BuildShardResult{Shard: "npm", Data: data}
	after, err := fst.ApplyDeltaToResult(before, ids[:3], nil, 1000) // 3 advisories withdrawn
	if err != nil {
		t.Fatal(err)
	}
	if err := checkShrink(before, after, 0.02); err == nil {
		t.Error("removing 3% of ranges passed a 2% limit")
	}
	if err := checkShrink(before, after, 0.05); err != nil {
		t.Errorf("removing 3%% failed a 5%% limit: %v", err)
	}
	if err := checkShrink(before, after, 1); err != nil {
		t.Errorf("limit 1 should disable the check: %v", err)
	}
}

// A live bundle this build can't read (an older format after a bump) is
// "incomparable", not an error that would block the full replacing it.
func TestDriftReportsAnUnreadableChain(t *testing.T) {
	osv := &fakeOSV{zip: zipWith(t, map[string]string{"GHSA-old.json": advOld}), modified: "2026-05-27T10:00:00Z,npm/GHSA-old.json\n"}
	srv := httptest.NewServer(osv)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	full, junk := filepath.Join(dir, "full.tar"), filepath.Join(dir, "old-format.tar")
	runBuildFull([]string{"--ecosystems=npm", "--base-url=" + srv.URL, "--out=" + full})
	if err := os.WriteFile(junk, []byte("an older bundle format"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := driftReport(context.Background(), full, junk, srv.URL, io.Discard); !errors.Is(err, errChainUnreadable) {
		t.Fatalf("err = %v, want errChainUnreadable", err)
	}
}
