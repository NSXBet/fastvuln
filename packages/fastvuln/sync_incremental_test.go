package fastvuln_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/streamtest"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// syncFixture is a stream in memory and a database syncing from it, on a
// clock that passes the minimum interval before every sync.
type syncFixture struct {
	t   *testing.T
	mem *memStream
	st  *stream.Store
	db  *fastvuln.DB
	now time.Time
}

func newSyncFixture(t *testing.T) *syncFixture {
	t.Helper()
	f := &syncFixture{t: t, mem: &memStream{}, now: s0}
	clock := func() time.Time { return f.now }
	f.st = &stream.Store{Backend: f.mem, Now: clock}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	f.db = db
	return f
}

func (f *syncFixture) publish(bundle []byte) *stream.Pointer {
	f.t.Helper()
	p, err := f.st.Publish(context.Background(), bundle, stream.PublishOptions{})
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

// sync runs one Sync two hours later, and forgets what was counted before it.
func (f *syncFixture) sync() (*fastvuln.SyncResult, error) {
	f.now = f.now.Add(2 * time.Hour)
	f.mem.downloads, f.mem.bytes = nil, 0
	return f.db.Sync(context.Background(), fastvuln.SyncOptions{Store: f.st})
}

// editPointer rewrites the published pointer, as a stream that lies would.
func (f *syncFixture) editPointer(edit func(p *stream.Pointer)) {
	f.t.Helper()
	var p stream.Pointer
	if err := json.Unmarshal(f.mem.pointer, &p); err != nil {
		f.t.Fatal(err)
	}
	edit(&p)
	body, err := json.Marshal(&p)
	if err != nil {
		f.t.Fatal(err)
	}
	f.mem.pointer = body
	f.mem.version++
}

// storeBlob stores data compressed and returns its descriptor.
func (f *syncFixture) storeBlob(data []byte) *stream.Blob {
	f.t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		f.t.Fatal(err)
	}
	z := enc.EncodeAll(data, nil)
	sha := fmt.Sprintf("%x", sha256.Sum256(z))
	f.mem.blobs[sha] = z
	return &stream.Blob{Sha256: sha, Size: int64(len(z)), Encoding: stream.EncodingZstd}
}

// liveDir is the data directory the database answers from.
func (f *syncFixture) liveDir() string {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.db.Dir(), "CURRENT"))
	if err != nil {
		f.t.Fatal(err)
	}
	return filepath.Join(f.db.Dir(), strings.TrimSpace(string(b)))
}

// knows reports the npm packages, of those asked, the database flags at 1.5.0.
func (f *syncFixture) knows(pkgs ...string) []string {
	f.t.Helper()
	e, err := f.db.Engine()
	if err != nil {
		f.t.Fatal(err)
	}
	defer e.Close()
	var out []string
	for _, pkg := range pkgs {
		if e.Check("npm", pkg, "1.5.0") == vulndb.VerdictVulnerable {
			out = append(out, pkg)
		}
	}
	return out
}

func pointerFile(t *testing.T, p *stream.Pointer, path string) *stream.File {
	t.Helper()
	for i := range p.Files {
		if p.Files[i].Path == path {
			return &p.Files[i]
		}
	}
	t.Fatalf("pointer has no %s", path)
	return nil
}

// blobsOf returns the blobs of paths, in that order, and their total size.
func blobsOf(t *testing.T, p *stream.Pointer, paths ...string) ([]string, int64) {
	t.Helper()
	shas := make([]string, 0, len(paths))
	var size int64
	for _, path := range paths {
		b := pointerFile(t, p, path).Blob
		if b == nil {
			t.Fatalf("%s has no blob", path)
		}
		shas = append(shas, b.Sha256)
		size += b.Size
	}
	return shas, size
}

var allPkgs = []string{"lodash", "left-pad", "is-odd", "event-stream"}

// What a sync transfers, counted at the stream: everything once, then after
// each delta tick the manifest and the delta layer, and after a compaction
// the base files it rebuilt.
func TestSyncDownloadsOnlyWhatChanged(t *testing.T) {
	f := newSyncFixture(t)
	base := streamtest.Bundle(t, "lodash", s0)
	delta1 := streamtest.Delta(t, base, "left-pad", s0.Add(time.Minute))
	delta2 := streamtest.Delta(t, delta1, "is-odd", s0.Add(2*time.Minute))
	compacted := streamtest.Compacted(t, delta2, "event-stream", s0.Add(3*time.Minute))
	tick := []string{"manifest.json", "npm/secondary.bin"}

	for _, tc := range []struct {
		name   string
		bundle []byte
		want   []string // the files downloaded, in order
		reused int      // the files taken from the previous database
		knows  []string
	}{
		{"cold start", base,
			[]string{"manifest.json", "npm/fst.bin", "npm/ranges.bin", "npm/versions.dict", "npm/advisories.dict", "npm/advisories.meta"}, 0,
			[]string{"lodash"}},
		{"delta tick", delta1, tick, 5, []string{"lodash", "left-pad"}},
		{"next delta tick", delta2, tick, 5, []string{"lodash", "left-pad", "is-odd"}},
		// The base is rebuilt, so it is downloaded again; the version
		// dictionary came out the same (every advisory covers [1.0.0,
		// 2.0.0)) and is reused. The delta layer is empty: nothing to fetch.
		{"compaction", compacted,
			[]string{"manifest.json", "npm/fst.bin", "npm/ranges.bin", "npm/advisories.dict", "npm/advisories.meta"}, 1,
			allPkgs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := f.publish(tc.bundle)
			prev := ""
			if tc.reused > 0 {
				prev = f.liveDir()
			}
			res, err := f.sync()
			if err != nil || res.Outcome != fastvuln.SyncInstalled || res.State.BundleSha256 != p.Sha256 {
				t.Fatalf("sync: %+v %v", res, err)
			}
			blobs, size := blobsOf(t, p, tc.want...)
			if !slices.Equal(f.mem.downloads, blobs) {
				t.Fatalf("downloaded blobs %v, want those of %v", f.mem.downloads, tc.want)
			}
			if f.mem.bytes != size || res.Bytes != size || res.Files != len(tc.want) || res.Reused != tc.reused {
				t.Fatalf("stream served %d bytes; result says %d bytes, %d files, %d reused; want %d bytes, %d files, %d reused",
					f.mem.bytes, res.Bytes, res.Files, res.Reused, size, len(tc.want), tc.reused)
			}
			if err := f.db.Verify(); err != nil {
				t.Fatal(err)
			}
			if got := f.knows(allPkgs...); !slices.Equal(got, tc.knows) {
				t.Fatalf("database flags %v, want %v", got, tc.knows)
			}
			// A reused file is the previous database's file, not a copy.
			if prev != "" && runtime.GOOS != "windows" {
				a, errA := os.Stat(filepath.Join(prev, "npm", "versions.dict"))
				b, errB := os.Stat(filepath.Join(f.liveDir(), "npm", "versions.dict"))
				if errA != nil || errB != nil || !os.SameFile(a, b) {
					t.Fatalf("reused file is not a link to the previous one: %v %v", errA, errB)
				}
			}
		})
	}

	// Nothing new: no blob at all.
	res, err := f.sync()
	if err != nil || res.Outcome != fastvuln.SyncUnchanged || len(f.mem.downloads) != 0 || res.Bytes != 0 {
		t.Fatalf("unchanged stream: %+v %v, %d blobs", res, err, len(f.mem.downloads))
	}
}

// A stream that serves something other than what it published. Each sync
// fails, nothing of it is left on disk, and the database installed before
// keeps answering.
func TestSyncRefusesATamperedStream(t *testing.T) {
	base := streamtest.Bundle(t, "lodash", s0)
	delta := streamtest.Delta(t, base, "left-pad", s0.Add(time.Minute))
	_, deltaFiles, err := fst.SplitBundle(delta)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		tamper func(f *syncFixture, p *stream.Pointer)
		want   error  // errors.Is, when set
		text   string // else part of the message
	}{
		{"a corrupted blob", func(f *syncFixture, p *stream.Pointer) {
			sha := pointerFile(f.t, p, "npm/secondary.bin").Blob.Sha256
			b := bytes.Clone(f.mem.blobs[sha])
			b[len(b)/2] ^= 0xFF
			f.mem.blobs[sha] = b
		}, stream.ErrIntegrity, ""},
		{"a corrupted manifest", func(f *syncFixture, p *stream.Pointer) {
			sha := pointerFile(f.t, p, "manifest.json").Blob.Sha256
			f.mem.blobs[sha] = f.mem.blobs[sha][:len(f.mem.blobs[sha])-4]
		}, stream.ErrIntegrity, ""},
		// The pointer vouches for the blob, which unpacks to megabytes for
		// a file declared in bytes.
		{"a blob that decompresses past its declared size", func(f *syncFixture, _ *stream.Pointer) {
			bomb := f.storeBlob(bytes.Repeat([]byte{0}, 32<<20))
			f.editPointer(func(p *stream.Pointer) { pointerFile(f.t, p, "npm/secondary.bin").Blob = bomb })
		}, stream.ErrIntegrity, ""},
		{"a pointer that names a file outside its shard", func(f *syncFixture, _ *stream.Pointer) {
			f.editPointer(func(p *stream.Pointer) { pointerFile(f.t, p, "npm/secondary.bin").Path = "npm/../../secondary.bin" })
		}, stream.ErrInvalidPointer, ""},
		{"a pointer that names a file outside the database", func(f *syncFixture, _ *stream.Pointer) {
			f.editPointer(func(p *stream.Pointer) { pointerFile(f.t, p, "npm/secondary.bin").Path = "../CURRENT" })
		}, stream.ErrInvalidPointer, ""},
		// The manifest is authentic to the pointer and names a shard that
		// is a path: its files would be written outside the database.
		{"a manifest that names a shard outside the database", func(f *syncFixture, _ *stream.Pointer) {
			manifest := bytes.ReplaceAll(deltaFiles[0].Data, []byte(`"npm"`), []byte(`"../npm"`))
			blob := f.storeBlob(manifest)
			f.editPointer(func(p *stream.Pointer) {
				p.Sha256 = fmt.Sprintf("%x", sha256.Sum256(manifest))
				p.Files[0] = stream.File{Path: "manifest.json", Sha256: p.Sha256, Size: int64(len(manifest)), Blob: blob}
			})
		}, nil, "invalid shard name"},
		// Pointer and blob agree with each other, not with the manifest.
		{"a file that is not what the manifest names", func(f *syncFixture, _ *stream.Pointer) {
			other := []byte("not the delta layer")
			blob := f.storeBlob(other)
			f.editPointer(func(p *stream.Pointer) {
				*pointerFile(f.t, p, "npm/secondary.bin") = stream.File{
					Path: "npm/secondary.bin", Sha256: fmt.Sprintf("%x", sha256.Sum256(other)), Size: int64(len(other)), Blob: blob,
				}
			})
		}, stream.ErrIntegrity, "in the manifest"},
		// The machine holds npm/fst.bin and npm/ranges.bin and would reuse
		// them without asking the stream for either: the pointer and the
		// manifest must still agree on them.
		{"a file the manifest names and the pointer does not", func(f *syncFixture, _ *stream.Pointer) {
			f.editPointer(func(p *stream.Pointer) {
				p.Files = slices.DeleteFunc(p.Files, func(x stream.File) bool { return x.Path == "npm/fst.bin" })
			})
		}, stream.ErrIntegrity, "current.json does not"},
		{"a file the pointer names with another hash than the manifest", func(f *syncFixture, _ *stream.Pointer) {
			f.editPointer(func(p *stream.Pointer) {
				pointerFile(f.t, p, "npm/ranges.bin").Sha256 = strings.Repeat("0", 64)
			})
		}, stream.ErrIntegrity, "in the manifest"},
		{"a blob the stream does not serve", func(f *syncFixture, p *stream.Pointer) {
			f.mem.failBlob = pointerFile(f.t, p, "npm/secondary.bin").Blob.Sha256
		}, nil, "503"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSyncFixture(t)
			p1 := f.publish(base)
			if _, err := f.sync(); err != nil {
				t.Fatal(err)
			}
			live := f.liveDir()
			tc.tamper(f, f.publish(delta))

			_, syncErr := f.sync()
			if syncErr == nil || (tc.want != nil && !errors.Is(syncErr, tc.want)) || !strings.Contains(syncErr.Error(), tc.text) {
				t.Fatalf("err = %v, want %v %q", syncErr, tc.want, tc.text)
			}
			st, err := f.db.State()
			if err != nil || st.BundleSha256 != p1.Sha256 || !st.FailedAt.Equal(f.now) || f.liveDir() != live {
				t.Fatalf("the installed database changed: %+v %v", st, err)
			}
			if err := f.db.Verify(); err != nil {
				t.Fatal(err)
			}
			if got := f.knows("lodash", "left-pad"); !slices.Equal(got, []string{"lodash"}) {
				t.Fatalf("database flags %v, want the base only", got)
			}
			// The sync may record the timestamp and error class, but no
			// raw diagnostic or file from the refused bundle may stay.
			marker := filepath.Join(f.db.Dir(), "sync-failure.json")
			safe, err := json.Marshal(localdb.SyncFailure{At: f.now.UTC(), Code: string(fastvuln.SyncErrorCode(syncErr))})
			if err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(marker); err != nil || !bytes.Equal(got, safe) {
				t.Fatalf("wrong classified failure: %q, %v", got, err)
			}
			for _, dir := range []string{f.db.Dir(), filepath.Dir(f.db.Dir())} {
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range entries {
					switch name := e.Name(); {
					case dir == f.db.Dir() && (name == "CURRENT" || name == "sync.lock" || name == filepath.Base(live)):
					case dir == f.db.Dir() && name == filepath.Base(marker):
					case dir != f.db.Dir() && name == filepath.Base(f.db.Dir()):
					default:
						t.Errorf("left %s in %s", name, dir)
					}
				}
			}

			// The stream repaired, the same machine catches up.
			f.mem.failBlob = ""
			p3 := f.publish(streamtest.Delta(t, delta, "is-odd", s0.Add(2*time.Minute)))
			if _, err := f.sync(); err != nil {
				t.Fatalf("sync after the stream was repaired: %v", err)
			}
			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("sync recovery did not clear the failure: %v", err)
			}
			if st, err := f.db.State(); err != nil || st.BundleSha256 != p3.Sha256 || !st.FailedAt.IsZero() {
				t.Fatalf("after the repair: %+v %v", st, err)
			}
		})
	}
}

// A file of the installed database that changed on disk is not carried into
// the next one: it is hashed before it is reused, fails, and is downloaded
// like a file the machine never had. If the stream cannot supply it, the
// sync fails and the database stays as it was.
func TestSyncDoesNotReuseAModifiedFile(t *testing.T) {
	base := streamtest.Bundle(t, "lodash", s0)
	delta := streamtest.Delta(t, base, "left-pad", s0.Add(time.Minute))
	_, baseFiles, err := fst.SplitBundle(base)
	if err != nil {
		t.Fatal(err)
	}
	var ranges []byte
	for _, bf := range baseFiles {
		if bf.Path == "npm/ranges.bin" {
			ranges = bf.Data
		}
	}
	for _, tc := range []struct {
		name   string
		modify func(path string) error
		posix  bool
	}{
		{"a flipped byte, same size", func(p string) error {
			b := bytes.Clone(ranges)
			b[len(b)-1] ^= 0xFF
			return os.WriteFile(p, b, 0o644)
		}, false},
		{"truncated", func(p string) error { return os.Truncate(p, int64(len(ranges)/2)) }, false},
		{"removed", os.Remove, false},
		// The right bytes, behind a link to a file outside the database
		// that anyone could change later.
		{"replaced by a symlink", func(p string) error {
			elsewhere := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(p))), "elsewhere.bin")
			if err := os.WriteFile(elsewhere, ranges, 0o644); err != nil {
				return err
			}
			if err := os.Remove(p); err != nil {
				return err
			}
			return os.Symlink(elsewhere, p)
		}, true},
	} {
		for _, served := range []bool{true, false} {
			name := tc.name
			if !served {
				name += ", and the stream cannot serve it"
			}
			t.Run(name, func(t *testing.T) {
				if tc.posix && runtime.GOOS == "windows" {
					t.Skip("symlinks need a privilege")
				}
				f := newSyncFixture(t)
				p1 := f.publish(base)
				if _, err := f.sync(); err != nil {
					t.Fatal(err)
				}
				if err := tc.modify(filepath.Join(f.liveDir(), "npm", "ranges.bin")); err != nil {
					t.Fatal(err)
				}
				p2 := f.publish(delta)
				if !served {
					f.mem.failBlob = pointerFile(t, p2, "npm/ranges.bin").Blob.Sha256
				}
				res, err := f.sync()
				if !served {
					if err == nil {
						t.Fatal("installed a database with a file nobody supplied")
					}
					if st, err := f.db.State(); err != nil || st.BundleSha256 != p1.Sha256 {
						t.Fatalf("the installed database changed: %+v %v", st, err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				want, size := blobsOf(t, p2, "manifest.json", "npm/ranges.bin", "npm/secondary.bin")
				if !slices.Equal(f.mem.downloads, want) || res.Bytes != size || res.Reused != 4 {
					t.Fatalf("downloaded %v (%d bytes, %d reused), want the manifest, the modified file and the delta layer", f.mem.downloads, res.Bytes, res.Reused)
				}
				if err := f.db.Verify(); err != nil {
					t.Fatalf("the new database carries the modified file: %v", err)
				}
				if fi, err := os.Lstat(filepath.Join(f.liveDir(), "npm", "ranges.bin")); err != nil || !fi.Mode().IsRegular() {
					t.Fatalf("ranges.bin in the new database: %v %v", fi, err)
				}
				if got := f.knows("lodash", "left-pad"); !slices.Equal(got, []string{"lodash", "left-pad"}) {
					t.Fatalf("database flags %v", got)
				}
			})
		}
	}
}

// otherOrigin is a stream with another name: a database synced from it has
// another State.Origin.
type otherOrigin struct{ *memStream }

func (otherOrigin) String() string { return "mem://elsewhere" }

// A machine whose database came from somewhere else (another stream, a local
// build, an older fastvuln) still reuses the files that match: what counts is
// the sha256 of each file, not where the database came from.
func TestSyncReusesFilesOfAnotherOrigin(t *testing.T) {
	ctx := context.Background()
	f := newSyncFixture(t)
	base := streamtest.Bundle(t, "lodash", s0)
	elsewhere := &stream.Store{Backend: otherOrigin{&memStream{}}, Now: func() time.Time { return f.now }}
	if _, err := elsewhere.Publish(ctx, base, stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	if res, err := f.db.Sync(ctx, fastvuln.SyncOptions{Store: elsewhere}); err != nil || res.State.Origin != "mem://elsewhere" {
		t.Fatalf("sync from the other stream: %+v %v", res, err)
	}

	p := f.publish(streamtest.Delta(t, base, "left-pad", s0.Add(time.Minute)))
	res, err := f.sync()
	want, _ := blobsOf(t, p, "manifest.json", "npm/secondary.bin")
	if err != nil || res.Outcome != fastvuln.SyncInstalled || res.State.Origin != "mem://stream" || res.Reused != 5 || !slices.Equal(f.mem.downloads, want) {
		t.Fatalf("sync over another origin's database: %+v %v, downloaded %v", res, err, f.mem.downloads)
	}
}

// A delta tick does not advance built_at, so a stream that serves an older
// delta of the same full build (a fault, or a replay) passes the built_at
// guard. The per-shard cursors catch it: the database keeps what it knows,
// and Force still installs the older bundle on purpose.
func TestSyncRefusesAnOlderDeltaOfTheSameBuild(t *testing.T) {
	base := streamtest.Bundle(t, "lodash", s0)
	d1 := streamtest.Delta(t, base, "left-pad", s0.Add(time.Minute))
	d2 := streamtest.Delta(t, d1, "is-odd", s0.Add(2*time.Minute))
	f := newSyncFixture(t)
	f.publish(base)
	f.publish(d1)
	older := slices.Clone(f.mem.pointer)
	p2 := f.publish(d2)
	if _, err := f.sync(); err != nil {
		t.Fatal(err)
	}

	f.mem.pointer = older
	f.mem.version++
	_, err := f.sync()
	if !errors.Is(err, fastvuln.ErrRollback) || !strings.Contains(err.Error(), "shard npm cursor") {
		t.Fatalf("an older delta: %v, want ErrRollback naming the shard", err)
	}
	if st, err := f.db.State(); err != nil || st.BundleSha256 != p2.Sha256 {
		t.Fatalf("the installed database changed: %+v %v", st, err)
	}
	if got := f.knows("lodash", "left-pad", "is-odd"); !slices.Equal(got, []string{"lodash", "left-pad", "is-odd"}) {
		t.Fatalf("database flags %v after the refused sync", got)
	}

	res, err := f.db.Sync(context.Background(), fastvuln.SyncOptions{Store: f.st, Force: true})
	if err != nil || res.Outcome != fastvuln.SyncInstalled {
		t.Fatalf("forced: %+v %v", res, err)
	}
	if got := f.knows("lodash", "left-pad", "is-odd"); !slices.Equal(got, []string{"lodash", "left-pad"}) {
		t.Fatalf("database flags %v after the forced sync, want the older delta", got)
	}
}
