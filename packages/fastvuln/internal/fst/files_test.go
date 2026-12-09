package fst

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A bundle splits into its files and joins back to the same bytes: a stream
// stores the files, and a publisher gets the tarball it published.
func TestSplitJoinBundleRoundTrip(t *testing.T) {
	bundle := packDirTestBundle(t)
	m, files, err := SplitBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if files[0].Path != ManifestPath {
		t.Fatalf("first file %q, want the manifest", files[0].Path)
	}
	refs := m.Files()
	if len(files) != 1+len(refs) {
		t.Fatalf("%d files for %d the manifest names", len(files), len(refs))
	}
	for i, ref := range refs {
		f := files[1+i]
		sum := sha256.Sum256(f.Data)
		if f.Path != ref.Path || f.Sha256 != ref.Sha256 || hex.EncodeToString(sum[:]) != ref.Sha256 {
			t.Fatalf("file %d: %s %s, manifest names %s %s", i, f.Path, f.Sha256, ref.Path, ref.Sha256)
		}
		if !ValidFilePath(f.Path) {
			t.Fatalf("%s is not a valid file path", f.Path)
		}
	}
	var joined bytes.Buffer
	if err := JoinBundle(&joined, files); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(joined.Bytes(), bundle) {
		t.Fatalf("joined bundle is %d bytes and differs from the %d packed", joined.Len(), len(bundle))
	}
}

func TestValidFilePath(t *testing.T) {
	cases := []struct {
		path string
		ok   bool
	}{
		{"manifest.json", true},
		{"npm/fst.bin", true},
		{"npm/secondary.bin", true},
		{"Rocky Linux/advisories.meta", true},
		{"crates.io/ranges.bin", true},
		{"", false},
		{"fst.bin", false},
		{"npm", false},
		{"npm/", false},
		{"npm/manifest.json", false},
		{"npm/state.json", false},
		{"npm/sub/fst.bin", false},
		{"npm/../npm/fst.bin", false},
		{"../npm/fst.bin", false},
		{"../fst.bin", false},
		{"./fst.bin", false},
		{"/fst.bin", false},
		{"/etc/fst.bin", false},
		{"npm\\fst.bin", false},
		{"NUL/fst.bin", false},
		{"npm/fst.bin/", false},
		{"npm/FST.BIN", false},
	}
	for _, tc := range cases {
		if got := ValidFilePath(tc.path); got != tc.ok {
			t.Errorf("ValidFilePath(%q) = %v, want %v", tc.path, got, tc.ok)
		}
	}
}

// writeDirFixture writes bundle as a directory and returns its manifest
// bytes with a fetch that serves the bundle's files and records what was asked.
func writeDirFixture(t *testing.T, bundle []byte) (manifest []byte, fetch FetchFunc, asked *[]string) {
	t.Helper()
	_, files, err := SplitBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string][]byte{}
	for _, f := range files {
		byPath[f.Path] = f.Data
	}
	asked = new([]string)
	return byPath[ManifestPath], func(path string, w io.Writer) error {
		*asked = append(*asked, path)
		b, ok := byPath[path]
		if !ok {
			return errors.New("no such file: " + path)
		}
		_, err := w.Write(b)
		return err
	}, asked
}

// WriteDir takes a file from the previous directory only when its bytes hash
// to what the new manifest names; anything else it fetches. A file of the
// previous directory is never changed.
func TestWriteDirReusesOnlyWhatMatches(t *testing.T) {
	bundle := packDirTestBundle(t)
	const victim = "npm/ranges.bin"
	cases := []struct {
		name    string
		prepare func(t *testing.T, prev string)
		fetched []string // nil: nothing
		all     bool     // every file is fetched
	}{
		{name: "an intact directory is reused whole", prepare: func(*testing.T, string) {}},
		{name: "a flipped byte", fetched: []string{victim}, prepare: func(t *testing.T, prev string) {
			p := filepath.Join(prev, victim)
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			b[len(b)/2] ^= 0xff
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a truncated file", fetched: []string{victim}, prepare: func(t *testing.T, prev string) {
			if err := os.Truncate(filepath.Join(prev, victim), 3); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a missing file", fetched: []string{victim}, prepare: func(t *testing.T, prev string) {
			if err := os.Remove(filepath.Join(prev, victim)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a symlink in place of the file", fetched: []string{victim}, prepare: func(t *testing.T, prev string) {
			p := filepath.Join(prev, victim)
			other := filepath.Join(t.TempDir(), "elsewhere")
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(other, b, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, p); err != nil {
				t.Skip("no symlinks here:", err)
			}
		}},
		{name: "a previous manifest that does not parse", all: true, prepare: func(t *testing.T, prev string) {
			if err := os.WriteFile(filepath.Join(prev, ManifestPath), []byte("{"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			prev, next := filepath.Join(root, "prev"), filepath.Join(root, "next")
			if _, err := WriteBundleDir(bytes.NewReader(bundle), prev); err != nil {
				t.Fatal(err)
			}
			tc.prepare(t, prev)
			manifest, fetch, asked := writeDirFixture(t, bundle)
			m, rep, err := WriteDir(next, manifest, prev, fetch)
			if err != nil {
				t.Fatal(err)
			}
			want := tc.fetched
			if tc.all {
				for _, ref := range m.Files() {
					want = append(want, ref.Path)
				}
			}
			if strings.Join(*asked, " ") != strings.Join(want, " ") {
				t.Fatalf("fetched %v, want %v", *asked, want)
			}
			if total := len(m.Files()); rep.Fetched != len(want) || rep.Reused != total-len(want) {
				t.Fatalf("report %+v for %d files, %d of them fetched", rep, total, len(want))
			}
			if err := VerifyDir(next); err != nil {
				t.Fatalf("the new directory does not verify: %v", err)
			}
		})
	}
}

// A fetch that fails, or serves bytes the manifest does not name, leaves no
// directory behind; with no previous directory every file is fetched.
func TestWriteDirRefusesWhatTheManifestDoesNotName(t *testing.T) {
	bundle := packDirTestBundle(t)
	cases := []struct {
		name  string
		serve func(path string, good []byte) ([]byte, error)
		want  string
	}{
		{name: "one byte off", want: "sha256 mismatch", serve: func(path string, good []byte) ([]byte, error) {
			if path == "PyPI/fst.bin" {
				good = append([]byte{}, good...)
				good[0] ^= 1
			}
			return good, nil
		}},
		{name: "an extra byte", want: "sha256 mismatch", serve: func(path string, good []byte) ([]byte, error) {
			if path == "PyPI/fst.bin" {
				return append(append([]byte{}, good...), 0), nil
			}
			return good, nil
		}},
		{name: "bytes for a file the manifest says is empty", want: "sha256 mismatch", serve: func(path string, good []byte) ([]byte, error) {
			if path == "PyPI/secondary.bin" {
				return []byte("x"), nil
			}
			return good, nil
		}},
		{name: "a fetch that fails", want: "stream went away", serve: func(path string, good []byte) ([]byte, error) {
			if path == "npm/advisories.meta" {
				return nil, errors.New("stream went away")
			}
			return good, nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manifest, fetch, _ := writeDirFixture(t, bundle)
			dir := filepath.Join(t.TempDir(), "db")
			_, _, err := WriteDir(dir, manifest, "", func(path string, w io.Writer) error {
				var good bytes.Buffer
				if err := fetch(path, &good); err != nil {
					return err
				}
				b, err := tc.serve(path, good.Bytes())
				if err != nil {
					return err
				}
				_, err = w.Write(b)
				return err
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
				t.Fatalf("the refused directory was left behind: %v", statErr)
			}
		})
	}
}
