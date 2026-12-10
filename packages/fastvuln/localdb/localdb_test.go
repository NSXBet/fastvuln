package localdb

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// testBundle builds a one-shard npm bundle where pkg@1.0.0 is malware.
func testBundle(t *testing.T, pkg string, builtAt time.Time) ([]byte, string) {
	t.Helper()
	data, err := fst.BuildShardFromRanges("npm", []fst.ExtractedRange{
		{Pkg: pkg, Intro: "1.0.0", Fixed: "1.0.0", Kind: fst.KindPoint, Adv: "MAL-" + pkg},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := &fst.Manifest{BuiltAt: builtAt, Source: "osv", Shards: []string{"npm"}}
	m.SetCursor("npm", builtAt)
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, m, []*fst.BuildShardResult{{Shard: "npm", Data: data}}); err != nil {
		t.Fatal(err)
	}
	_, files, err := fst.SplitBundle(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), files[0].Sha256
}

func newDB(t *testing.T) (*DB, *time.Time) {
	t.Helper()
	db, err := Open(t.TempDir(), "osv")
	if err != nil {
		t.Fatal(err)
	}
	now := t0
	db.Now = func() time.Time { return now }
	return db, &now
}

func dataDirs(t *testing.T, db *DB) []string {
	t.Helper()
	entries, err := os.ReadDir(db.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), dataPrefix) || strings.HasPrefix(e.Name(), ".tmp-") {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestInstallAndOpen(t *testing.T) {
	db, _ := newDB(t)
	if _, err := db.State(); !errors.Is(err, ErrMissing) {
		t.Fatalf("empty db: %v", err)
	}
	if _, _, err := db.Engine(nil, nil); !errors.Is(err, ErrMissing) {
		t.Fatalf("empty db engine: %v", err)
	}

	b, sha := testBundle(t, "evil", t0.Add(-time.Hour))
	if err := db.Install(b, State{Origin: "ghcr.io/x/y:current", PointerVersion: "sha256:p1", VerifiedAt: t0.Add(-time.Minute)}, sha); err != nil {
		t.Fatal(err)
	}
	st, err := db.State()
	if err != nil {
		t.Fatal(err)
	}
	if st.Origin != "ghcr.io/x/y:current" || st.Source != "osv" || st.BundleSha256 != sha ||
		!st.BuiltAt.Equal(t0.Add(-time.Hour)) || !st.CheckedAt.Equal(t0) || len(st.Shards) != 1 {
		t.Fatalf("state %+v", st)
	}
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}

	e, st2, err := db.Engine(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if st2.PointerVersion != "sha256:p1" {
		t.Fatalf("engine state %+v", st2)
	}
	if v, ms := e.Lookup("npm", "evil", "1.0.0"); v != fst.VerdictVulnerable || len(ms) != 1 || ms[0].Kind != fst.KindMalware {
		t.Fatalf("lookup %v %+v", v, ms)
	}
}

func TestVerifyBindsManifestToState(t *testing.T) {
	db, _ := newDB(t)
	b, sha := testBundle(t, "fixture", t0)
	if err := db.Install(b, State{VerifiedAt: t0}, sha); err != nil {
		t.Fatal(err)
	}
	dir, err := db.current()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, fst.ManifestPath)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(body, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fst.VerifyDir(dir); err != nil {
		t.Fatalf("the manifest still matches every shard: %v", err)
	}
	if err := db.Verify(); err == nil || !strings.Contains(err.Error(), "manifest sha256") {
		t.Fatalf("verify: got %v, want manifest sha256 mismatch", err)
	}
}

func TestVerifyRejectsFutureStateTimestamps(t *testing.T) {
	for name, set := range map[string]func(*State, time.Time){
		"built_at":    func(s *State, v time.Time) { s.BuiltAt = v },
		"verified_at": func(s *State, v time.Time) { s.VerifiedAt = v },
		"checked_at":  func(s *State, v time.Time) { s.CheckedAt = v },
		"failed_at":   func(s *State, v time.Time) { s.FailedAt = v },
	} {
		t.Run(name, func(t *testing.T) {
			db, _ := newDB(t)
			b, sha := testBundle(t, "fixture", t0)
			if err := db.Install(b, State{VerifiedAt: t0}, sha); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Update(func(s *State) { set(s, t0.Add(time.Second)) }); err != nil {
				t.Fatal(err)
			}
			if err := db.Verify(); err != nil {
				t.Fatalf("small skew: %v", err)
			}
			if _, err := db.Update(func(s *State) { set(s, t0.Add(time.Hour)) }); err != nil {
				t.Fatal(err)
			}
			if err := db.Verify(); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("verify: got %v, want future %s error", err, name)
			}
		})
	}
}

func TestReinstallSwapsAndCleansUp(t *testing.T) {
	db, now := newDB(t)
	b1, sha1 := testBundle(t, "one", t0)
	if err := db.Install(b1, State{Origin: "o"}, sha1); err != nil {
		t.Fatal(err)
	}
	// A reader that opened the first database keeps answering from it.
	old, _, err := db.Engine(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()

	*now = now.Add(time.Minute)
	b2, sha2 := testBundle(t, "two", t0.Add(time.Hour))
	if err := db.Install(b2, State{Origin: "o"}, sha2); err != nil {
		t.Fatal(err)
	}
	if got := dataDirs(t, db); len(got) != 2 {
		t.Fatalf("within the grace period both databases stay: %v", got)
	}
	e, st, err := db.Engine(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if st.BundleSha256 != sha2 || e.Check("npm", "two", "1.0.0") != fst.VerdictVulnerable || e.Check("npm", "one", "1.0.0") != fst.VerdictNotVulnerable {
		t.Fatalf("new database not live: %+v", st)
	}
	if old.Check("npm", "one", "1.0.0") != fst.VerdictVulnerable {
		t.Fatal("old reader lost its database")
	}

	// Past the grace period, the next install removes the replaced ones,
	// except the one it replaces itself (its grace starts now).
	*now = now.Add(2 * cleanupGrace)
	backdate(t, db)
	b3, sha3 := testBundle(t, "three", t0.Add(2*time.Hour))
	if err := db.Install(b3, State{Origin: "o"}, sha3); err != nil {
		t.Fatal(err)
	}
	if got := dataDirs(t, db); len(got) != 2 {
		t.Fatalf("want the live and the just-replaced database: %v", got)
	}
}

// backdate moves every data directory's mtime behind the fake clock's grace.
func backdate(t *testing.T, db *DB) {
	t.Helper()
	old := t0.Add(-24 * time.Hour)
	for _, name := range dataDirs(t, db) {
		if err := os.Chtimes(filepath.Join(db.Dir, name), old, old); err != nil {
			t.Fatal(err)
		}
	}
}

// A database live for days is kept for the grace period after it is
// replaced: the period counts from the replacement, not from its creation.
func TestGraceCountsFromReplacement(t *testing.T) {
	db, now := newDB(t)
	b1, sha1 := testBundle(t, "one", t0)
	if err := db.Install(b1, State{Origin: "o"}, sha1); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(72 * time.Hour)
	backdate(t, db)
	b2, sha2 := testBundle(t, "two", t0)
	if err := db.Install(b2, State{Origin: "o"}, sha2); err != nil {
		t.Fatal(err)
	}
	if got := dataDirs(t, db); len(got) != 2 {
		t.Fatalf("replaced database removed at once: %v", got)
	}
	*now = now.Add(2 * cleanupGrace)
	b3, sha3 := testBundle(t, "three", t0)
	if err := db.Install(b3, State{Origin: "o"}, sha3); err != nil {
		t.Fatal(err)
	}
	if got := dataDirs(t, db); len(got) != 2 {
		t.Fatalf("after the grace period, want the live and the just-replaced database: %v", got)
	}
}

func TestFailedInstallKeepsTheLiveDatabase(t *testing.T) {
	db, _ := newDB(t)
	b, sha := testBundle(t, "evil", t0)
	if err := db.Install(b, State{Origin: "o"}, sha); err != nil {
		t.Fatal(err)
	}
	if err := db.Install(b[:len(b)/2], State{Origin: "o"}, "bad0"); err == nil {
		t.Fatal("installed a truncated bundle")
	}
	st, err := db.State()
	if err != nil || st.BundleSha256 != sha {
		t.Fatalf("live database changed: %+v %v", st, err)
	}
	if got := dataDirs(t, db); len(got) != 1 {
		t.Fatalf("failed install left files: %v", got)
	}
}

// A process killed between writing the new directory and swapping CURRENT
// leaves an orphan directory: the old database must still load, and the
// orphan goes away later.
func TestInterruptedInstall(t *testing.T) {
	db, now := newDB(t)
	b, sha := testBundle(t, "evil", t0)
	if err := db.Install(b, State{Origin: "o"}, sha); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(db.Dir, ".tmp-12345")
	if err := os.MkdirAll(filepath.Join(orphan, "db", "npm"), 0o755); err != nil {
		t.Fatal(err)
	}
	e, _, err := db.Engine(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = e.Close()

	*now = now.Add(2 * cleanupGrace)
	backdate(t, db)
	if err := os.Chtimes(orphan, t0.Add(-24*time.Hour), t0.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	b2, sha2 := testBundle(t, "two", t0)
	if err := db.Install(b2, State{Origin: "o"}, sha2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("orphan kept: %v", err)
	}
}

func TestUpdate(t *testing.T) {
	db, _ := newDB(t)
	if _, err := db.Update(func(*State) {}); !errors.Is(err, ErrMissing) {
		t.Fatalf("update of a missing db: %v", err)
	}
	b, sha := testBundle(t, "evil", t0)
	if err := db.Install(b, State{Origin: "o", VerifiedAt: t0}, sha); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Update(func(s *State) { s.VerifiedAt = t0.Add(time.Hour); s.PointerVersion = "v2" }); err != nil {
		t.Fatal(err)
	}
	st, err := db.State()
	if err != nil || !st.VerifiedAt.Equal(t0.Add(time.Hour)) || st.PointerVersion != "v2" || st.BundleSha256 != sha {
		t.Fatalf("after update %+v %v", st, err)
	}
}

func TestFreshness(t *testing.T) {
	var none *State
	if f, _ := none.Freshness(t0, time.Hour); f != Missing {
		t.Fatalf("nil state: %v", f)
	}
	for _, tc := range []struct {
		verified time.Time
		want     Freshness
		age      time.Duration
	}{
		{t0.Add(-30 * time.Minute), Fresh, 30 * time.Minute},
		{t0.Add(-time.Hour), Fresh, time.Hour},
		{t0.Add(-61 * time.Minute), Stale, 61 * time.Minute},
		{t0.Add(time.Minute), Stale, 0}, // a future confirmation cannot vouch for freshness
		{time.Time{}, Stale, 0},
	} {
		st := &State{VerifiedAt: tc.verified}
		if f, age := st.Freshness(t0, time.Hour); f != tc.want || age != tc.age {
			t.Errorf("verified %v: %v %v, want %v %v", tc.verified, f, age, tc.want, tc.age)
		}
	}
}

func TestOpenRejectsBadNames(t *testing.T) {
	for _, name := range []string{"", ".", "..", "a/b", `a\b`} {
		if _, err := Open(t.TempDir(), name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
}

func TestCurrentMustNameADataDir(t *testing.T) {
	db, _ := newDB(t)
	if err := os.MkdirAll(db.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(db.Dir, currentFile), []byte("../../etc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := db.State(); err == nil {
		t.Fatal("followed a CURRENT outside the stream directory")
	}
}

// Concurrent installs, of the same bundle and of different ones (two syncs
// racing, the CLI and an editor plugin): every one succeeds and the live
// database is one of them, complete.
func TestConcurrentInstalls(t *testing.T) {
	db, _ := newDB(t)
	same, sameSha := testBundle(t, "same", t0)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, sha := same, sameSha
			if i%2 == 1 {
				b, sha = testBundle(t, fmt.Sprintf("p%d", i), t0)
			}
			errs <- db.Install(b, State{Origin: "o"}, sha)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	e, _, err := db.Engine(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
}

// Install rejects a malformed caller-supplied digest.
func TestInstallRefusesNonHexSha(t *testing.T) {
	db, _ := newDB(t)
	b, _ := testBundle(t, "evil", t0)
	for _, sha := range []string{"", "../x", "abc/def", "zz"} {
		if err := db.Install(b, State{Origin: "o"}, sha); err == nil {
			t.Fatalf("sha %q accepted", sha)
		}
	}
}
