package localdb

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
)

// filesOf returns bundle as the Files a stream would hand to InstallFiles,
// the sha256 of its manifest, and the list of paths the install asked for.
func filesOf(t *testing.T, bundle []byte) (f Files, sha string, asked *[]string) {
	t.Helper()
	_, files, err := fst.SplitBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string][]byte{}
	for _, file := range files {
		byPath[file.Path] = file.Data
	}
	var mu sync.Mutex
	asked = new([]string)
	sum := sha256.Sum256(byPath[fst.ManifestPath])
	return Files{Manifest: byPath[fst.ManifestPath], Fetch: func(path string, w io.Writer) error {
		mu.Lock()
		*asked = append(*asked, path)
		mu.Unlock()
		_, err := w.Write(byPath[path])
		return err
	}}, hex.EncodeToString(sum[:]), asked
}

// InstallFiles fetches what the live database does not hold and takes the
// rest from it; the bundle is named by the sha256 of its manifest.
func TestInstallFilesReusesTheLiveDatabase(t *testing.T) {
	bundle, _ := testBundle(t, "evil", t0)
	other, _ := testBundle(t, "other", t0)
	cases := []struct {
		name    string
		next    []byte
		noReuse bool
		fetched int
		reused  int
	}{
		{name: "the same bundle again", next: bundle, reused: 6},
		{name: "the same bundle, reuse off", next: bundle, noReuse: true, fetched: 6},
		// Another package with the same range: the index and the advisory
		// ids differ, the other four files are byte for byte the same.
		{name: "a bundle that shares four files", next: other, fetched: 2, reused: 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := newDB(t)
			first, firstSha, asked := filesOf(t, bundle)
			rep, err := db.InstallFiles(first, State{Origin: "o"})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Fetched != 6 || rep.Reused != 0 || len(*asked) != 6 {
				t.Fatalf("cold install: %+v, asked %v", rep, *asked)
			}
			if st, err := db.State(); err != nil || st.BundleSha256 != firstSha {
				t.Fatalf("state %+v %v, want bundle %s", st, err, firstSha)
			}

			next, nextSha, asked := filesOf(t, tc.next)
			next.NoReuse = tc.noReuse
			rep, err = db.InstallFiles(next, State{Origin: "o"})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Fetched != tc.fetched || rep.Reused != tc.reused || len(*asked) != tc.fetched {
				t.Fatalf("report %+v, asked %v; want %d fetched, %d reused", rep, *asked, tc.fetched, tc.reused)
			}
			if st, err := db.State(); err != nil || st.BundleSha256 != nextSha {
				t.Fatalf("state %+v %v, want bundle %s", st, err, nextSha)
			}
			if err := db.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A fetch that fails or serves the wrong bytes leaves the live database as it
// was and nothing half-written beside it.
func TestInstallFilesFailureKeepsTheLiveDatabase(t *testing.T) {
	cases := []struct {
		name  string
		fetch func(good func(string, io.Writer) error) func(string, io.Writer) error
	}{
		{name: "a fetch fails", fetch: func(good func(string, io.Writer) error) func(string, io.Writer) error {
			return func(path string, w io.Writer) error {
				if path == "npm/fst.bin" {
					return errors.New("stream went away")
				}
				return good(path, w)
			}
		}},
		{name: "a file is not what the manifest names", fetch: func(good func(string, io.Writer) error) func(string, io.Writer) error {
			return func(path string, w io.Writer) error {
				if path == "npm/fst.bin" {
					_, err := w.Write([]byte("not the index"))
					return err
				}
				return good(path, w)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := newDB(t)
			live, liveSha := testBundle(t, "evil", t0)
			if err := db.Install(live, State{Origin: "o"}, liveSha); err != nil {
				t.Fatal(err)
			}
			next, _ := testBundle(t, "other", t0)
			f, _, _ := filesOf(t, next)
			f.Fetch = tc.fetch(f.Fetch)
			if _, err := db.InstallFiles(f, State{Origin: "o"}); err == nil {
				t.Fatal("installed a bundle with a bad file")
			}
			st, err := db.State()
			if err != nil || st.BundleSha256 != liveSha {
				t.Fatalf("live database changed: %+v %v", st, err)
			}
			if got := dataDirs(t, db); len(got) != 1 {
				t.Fatalf("failed install left files: %v", got)
			}
			if err := db.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Installs of several bundles at once, each reusing what the live one holds:
// the lock keeps them apart, and what is left verifies.
func TestConcurrentInstallFiles(t *testing.T) {
	db, _ := newDB(t)
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := range 12 {
		b, _ := testBundle(t, fmt.Sprintf("p%d", i%3), t0)
		f, _, _ := filesOf(t, b)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := db.InstallFiles(f, State{Origin: "o"})
			errs <- err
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
