package fst

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	mmap "github.com/blevesearch/mmap-go"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// A bundle directory is a bundle unpacked on disk: manifest.json plus
// <shard>/<file> for every shard file. It is what a local database keeps, so a
// process opens it by mapping the files instead of reading and decompressing
// a tarball into the heap.

// FetchFunc writes the bytes of one bundle file to w. path is the file's path
// in the bundle, "<shard>/<name>".
type FetchFunc func(path string, w io.Writer) error

// DirReport says where the files of a directory built by WriteDir came from.
type DirReport struct {
	// Fetched files were written by the FetchFunc; Reused ones were taken
	// from the previous directory.
	Fetched, Reused int
	// FetchedBytes and ReusedBytes are their sizes on disk.
	FetchedBytes, ReusedBytes int64
}

// WriteBundleDir unpacks a bundle into dir, which must not exist yet. Every
// file is verified against the manifest first, so a directory that exists is
// a complete, checked bundle; on error nothing is left behind.
func WriteBundleDir(r io.Reader, dir string) (*Manifest, error) {
	_, _, raw, err := unpackBundle(r)
	if err != nil {
		return nil, err
	}
	manifest, _, err := WriteDir(dir, raw[ManifestPath], "", func(path string, w io.Writer) error {
		_, err := w.Write(raw[path])
		return err
	})
	return manifest, err
}

// WriteDir builds a bundle directory at dir, which must not exist yet, from
// the bundle's manifest.json and a way to get its files.
//
// A file that prev, an older bundle directory, records with the same sha256 is
// taken from there: hard-linked, or copied where the file system has no
// links. It is hashed again first, never trusted: a file damaged on disk
// since it was installed would otherwise be carried into every later
// directory, and opening a directory only checks sizes. A file that fails the
// hash is fetched like one prev does not have. An empty prev reuses nothing.
//
// Every other file comes from fetch and is hashed while it is written. The
// manifest is written last, and the finished directory is opened once: one
// that exists is a complete bundle that matches its manifest and loads. On
// error nothing is left behind.
func WriteDir(dir string, manifestJSON []byte, prev string, fetch FetchFunc) (*Manifest, DirReport, error) {
	return WriteDirRecorded(nil, dir, manifestJSON, prev, fetch)
}

// WriteDirRecorded is WriteDir with separate staging and open checks.
func WriteDirRecorded(rec *events.Recorder, dir string, manifestJSON []byte, prev string, fetch FetchFunc) (*Manifest, DirReport, error) {
	manifest, err := ParseManifest(manifestJSON)
	if err != nil {
		return nil, DirReport{}, err
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, DirReport{}, fmt.Errorf("bundle dir: %w", err)
	}
	sp := rec.Start(events.SpanSyncDownload)
	rep, err := writeDir(dir, manifest, manifestJSON, prev, fetch)
	rec.Set(sp, events.Int64(events.AttrBytes, rep.FetchedBytes), events.Int(events.AttrFiles, rep.Fetched),
		events.Int(events.AttrReused, rep.Reused))
	rec.End(sp)
	if err == nil {
		verify := rec.Start(events.SpanSyncVerify)
		rec.Set(verify, events.Int(events.AttrFiles, rep.Fetched+rep.Reused+1),
			events.Int64(events.AttrBytes, rep.FetchedBytes+rep.ReusedBytes+int64(len(manifestJSON))))
		err = verifyWrittenDir(dir)
		rec.End(verify)
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, DirReport{}, err
	}
	return manifest, rep, nil
}

func writeDir(dir string, manifest *Manifest, manifestJSON []byte, prev string, fetch FetchFunc) (DirReport, error) {
	var rep DirReport
	for _, name := range manifest.Shards {
		if _, ok := manifest.ShardMeta[name]; !ok {
			return rep, fmt.Errorf("bundle: shard %q has no shard_meta", name)
		}
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			return rep, fmt.Errorf("bundle dir: %w", err)
		}
	}
	// What prev says it holds, by path. Its manifest is only a hint of where
	// to look: every file taken from it is hashed below.
	have := map[string]string{}
	if prev != "" {
		if pm, err := ReadDirManifest(prev); err == nil {
			for _, ref := range pm.Files() {
				have[ref.Path] = ref.Sha256
			}
		}
	}
	for _, ref := range manifest.Files() {
		dst := filepath.Join(dir, filepath.FromSlash(ref.Path))
		if have[ref.Path] == ref.Sha256 {
			if n, ok := reuseFile(filepath.Join(prev, filepath.FromSlash(ref.Path)), dst, ref.Sha256); ok {
				rep.Reused++
				rep.ReusedBytes += n
				continue
			}
		}
		n, err := fetchFile(dst, ref, fetch)
		if err != nil {
			return rep, err
		}
		rep.Fetched++
		rep.FetchedBytes += n
	}
	// The manifest goes last: a directory with a manifest has all its files.
	if err := writeSynced(filepath.Join(dir, ManifestPath), manifestJSON); err != nil {
		return rep, err
	}
	// Make the entries durable too, before the caller renames the
	// directory into place. Best effort: Windows cannot sync a directory.
	for _, name := range manifest.Shards {
		syncDir(filepath.Join(dir, name))
	}
	syncDir(dir)
	return rep, nil
}

func verifyWrittenDir(dir string) error {
	// Matching hashes say the files are the publisher's; opening them says
	// this build can serve them (dictionaries decode, every FST loads).
	e, err := OpenDir(dir, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		return err
	}
	return e.Close()
}

// fetchFile writes one file from fetch, synced, and checks it against the
// manifest's sha256.
func fetchFile(dst string, ref FileRef, fetch FetchFunc) (int64, error) {
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return 0, fmt.Errorf("bundle dir: %w", err)
	}
	h := sha256.New()
	n := &countWriter{}
	err = fetch(ref.Path, io.MultiWriter(f, h, n))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, fmt.Errorf("bundle dir: write %s: %w", ref.Path, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != ref.Sha256 {
		return 0, fmt.Errorf("bundle: %s sha256 mismatch (got %s want %s)", ref.Path, got, ref.Sha256)
	}
	return n.n, nil
}

type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

// reuseFile puts src at dst if its bytes hash to want, and reports its size.
// It links first and hashes what it linked, so the bytes checked are the
// bytes kept; where linking fails it copies, hashing the copy.
func reuseFile(src, dst, want string) (int64, bool) {
	// A regular file only: a link to anything else could change under the
	// new directory after it was checked.
	if fi, err := os.Lstat(src); err != nil || !fi.Mode().IsRegular() {
		return 0, false
	}
	var n int64
	var got string
	if err := os.Link(src, dst); err == nil {
		n, got, err = hashFile(dst, io.Discard)
		if err != nil {
			got = ""
		}
	} else {
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return 0, false
		}
		n, got, err = hashFile(src, out)
		if err == nil {
			err = out.Sync()
		}
		if cerr := out.Close(); err != nil || cerr != nil {
			got = ""
		}
	}
	if got != want {
		_ = os.Remove(dst)
		return 0, false
	}
	return n, true
}

// hashFile copies the file at path to w and returns its size and sha256.
func hashFile(path string, w io.Writer) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(h, w), f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func syncDir(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}

func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("bundle dir: %w", err)
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("bundle dir: write %s: %w", path, err)
	}
	return nil
}

// ReadDirManifest reads a bundle directory's manifest.
func ReadDirManifest(dir string) (*Manifest, error) {
	body, err := os.ReadFile(filepath.Join(dir, ManifestPath))
	if err != nil {
		return nil, fmt.Errorf("bundle dir: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("bundle dir: manifest: %w", err)
	}
	if m.FormatVersion > BundleFormatVersion {
		return nil, fmt.Errorf("bundle dir: format version %d, want %d: %w", m.FormatVersion, BundleFormatVersion, ErrNewerFormat)
	}
	if m.FormatVersion != BundleFormatVersion {
		return nil, fmt.Errorf("bundle dir: format version %d, want %d: %w", m.FormatVersion, BundleFormatVersion, ErrOlderFormat)
	}
	if err := m.checkShardNames(); err != nil {
		return nil, fmt.Errorf("bundle dir: %w", err)
	}
	return &m, nil
}

// ReadDirRanges recovers the effective ranges of one installed shard.
func ReadDirRanges(dir string, manifest *Manifest, shard string) ([]ExtractedRange, error) {
	if _, ok := manifest.ShardMeta[shard]; !ok || !validShardName(shard) {
		return nil, fmt.Errorf("bundle dir: unknown shard %q", shard)
	}
	files := make(map[string][]byte, len(shardFiles))
	for _, name := range shardFiles {
		b, err := os.ReadFile(filepath.Join(dir, shard, name))
		if errors.Is(err, os.ErrNotExist) && name == "secondary.bin" {
			continue
		}
		if err != nil {
			return nil, err
		}
		files[name] = b
	}
	data, err := decodeShard(manifest, shard, func(name string) []byte { return files[name] }, true)
	if err != nil {
		return nil, err
	}
	return EffectiveRanges(&BuildShardResult{Shard: shard, Data: data})
}

// VerifyDir checks every file of a bundle directory against its manifest's
// sha256: what OpenDir skips to keep a cold start cheap.
func VerifyDir(dir string) error {
	m, err := ReadDirManifest(dir)
	if err != nil {
		return err
	}
	for _, name := range m.Shards {
		meta, ok := m.ShardMeta[name]
		if !ok {
			return fmt.Errorf("bundle dir: shard %q has no shard_meta", name)
		}
		for _, f := range shardFiles {
			b, err := os.ReadFile(filepath.Join(dir, name, f))
			if err != nil {
				return fmt.Errorf("bundle dir: %w", err)
			}
			if want, _ := meta.expected(f); sha256Hex(b) != want {
				return fmt.Errorf("bundle dir: shard %q: %s sha256 mismatch", name, f)
			}
		}
	}
	return nil
}

// OpenDir opens a bundle directory as a read-only Engine with no refresh: the
// files are memory-mapped. Start-up reads the manifest and the dictionary
// anchors, and marisa.Load checks the whole package trie of each shard
// (some 5 ms for npm); other pages are read as lookups touch them. shards selects the
// shards to load; empty loads all of them. Files are checked against the
// manifest's sizes, not its hashes (see VerifyDir).
//
// Close unmaps the files: no lookup may run concurrently with or after it.
func OpenDir(dir string, shards []string, logger *slog.Logger) (*Engine, error) {
	if logger == nil {
		logger = slog.Default()
	}
	m, err := ReadDirManifest(dir)
	if err != nil {
		return nil, err
	}
	if len(shards) == 0 {
		shards = m.Shards
	}
	inBundle := map[string]bool{}
	for _, s := range m.Shards {
		inBundle[s] = true
	}
	e := &Engine{cfg: Config{Shards: shards, Logger: logger}, logger: logger}
	state := &engineState{
		shards:   make(map[string]*shardState, len(shards)),
		builtAt:  m.BuiltAt,
		cursors:  map[string]time.Time{},
		loadedAt: time.Now(),
	}
	for _, name := range shards {
		if !inBundle[name] {
			_ = e.Close()
			return nil, fmt.Errorf("fst: shard %q missing from bundle (have %v)", name, m.Shards)
		}
		files := map[string][]byte{}
		for _, f := range shardFiles {
			b, unmap, err := mapFile(filepath.Join(dir, name, f))
			if err != nil {
				_ = e.Close()
				return nil, err
			}
			if unmap != nil {
				e.closers = append(e.closers, unmap)
			}
			files[f] = b
		}
		sd, err := decodeShard(m, name, func(f string) []byte { return files[f] }, false)
		if err != nil {
			_ = e.Close()
			return nil, err
		}
		ss, err := newShardState(name, sd)
		if err != nil {
			_ = e.Close()
			return nil, err
		}
		state.shards[name] = ss
		state.cursors[name] = m.Cursors[name]
	}
	e.state.Store(state)
	e.checkedAt.Store(state.loadedAt.UnixNano())
	return e, nil
}

// mapFile maps a file read-only. An empty file maps to nil (mmap refuses a
// zero length) with no unmap.
func mapFile(path string) ([]byte, func() error, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("bundle dir: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("bundle dir: %w", err)
	}
	if fi.Size() == 0 {
		return nil, nil, nil
	}
	m, err := mmap.Map(f, mmap.RDONLY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("bundle dir: map %s: %w", path, err)
	}
	return m, m.Unmap, nil
}

// errClosers joins the errors of closers.
func errClosers(closers []func() error) error {
	var errs []error
	for _, c := range closers {
		if err := c(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
