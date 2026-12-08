package fst

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	mmap "github.com/blevesearch/mmap-go"
)

// A bundle directory is a bundle unpacked on disk: manifest.json plus
// <shard>/<file> for every shard file. It is what a local database keeps, so a
// process opens it by mapping the files instead of reading and decompressing
// a tarball into the heap.

const manifestFile = "manifest.json"

// WriteBundleDir unpacks a bundle into dir, which must not exist yet. Every
// file is verified against the manifest first, so a directory that exists is
// a complete, checked bundle; on error nothing is left behind.
func WriteBundleDir(r io.Reader, dir string) (*Manifest, error) {
	manifest, shards, err := UnpackBundle(r)
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, fmt.Errorf("bundle dir: %w", err)
	}
	if err := writeBundleDir(dir, manifest, shards); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return manifest, nil
}

func writeBundleDir(dir string, manifest *Manifest, shards map[string]*shardData) error {
	for _, name := range manifest.Shards {
		sd := shards[name]
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			return fmt.Errorf("bundle dir: %w", err)
		}
		for _, f := range shardFiles {
			if err := writeSynced(filepath.Join(dir, name, f), sd.file(f)); err != nil {
				return err
			}
		}
	}
	body, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("bundle dir: %w", err)
	}
	// The manifest goes last: a directory with a manifest has all its files.
	if err := writeSynced(filepath.Join(dir, manifestFile), body); err != nil {
		return err
	}
	// Make the entries durable too, before the caller renames the
	// directory into place. Best effort: Windows cannot sync a directory.
	for _, name := range manifest.Shards {
		syncDir(filepath.Join(dir, name))
	}
	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}

func (sd *shardData) file(name string) []byte {
	switch name {
	case "fst.bin":
		return sd.fstBytes
	case "ranges.bin":
		return sd.rangesBlob
	case "versions.dict":
		return sd.versionsDict
	case "advisories.dict":
		return sd.advisoriesDict
	case "advisories.meta":
		return sd.advisoriesMeta
	case "secondary.bin":
		return sd.secondaryBin
	}
	return nil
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
	body, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		return nil, fmt.Errorf("bundle dir: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("bundle dir: manifest: %w", err)
	}
	if m.FormatVersion != BundleFormatVersion {
		return nil, fmt.Errorf("bundle dir: format version %d, want %d", m.FormatVersion, BundleFormatVersion)
	}
	if err := m.checkShardNames(); err != nil {
		return nil, fmt.Errorf("bundle dir: %w", err)
	}
	return &m, nil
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
// files are memory-mapped, so start-up costs the manifest and the dictionary
// anchors, and pages are read as lookups touch them. shards selects the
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
