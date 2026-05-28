// Package store defines the pluggable persistence contract for fastvuln
// snapshots and ships a local-file implementation.
//
// The Manager calls Load on boot (warm start) and Save after every successful
// Refresh. Users provide any backend — local file, object storage, RDBMS,
// Redis, an HTTP service — by implementing the Store interface.
//
//	type Store interface {
//	    Load(ctx) (*filter.Filter, error)   // ErrNoSnapshot if none yet
//	    Save(ctx, *filter.Filter) error
//	}
//
// See ARCHITECTURE.md §12 for cookbook examples (Postgres, S3, etc).
package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/NSXBet/fastvuln/filter"
)

// ErrNoSnapshot signals that the store currently has no snapshot to load.
// Manager treats this as "no warm start; run a refresh".
var ErrNoSnapshot = errors.New("store: no snapshot available")

// Store is the persistence contract. Implementations MUST be safe for
// concurrent Save and Load (Manager serializes calls, but external readers
// may also Load while Save is in flight). Save MUST be atomic from the
// reader's POV — either the old snapshot is visible, or the new one, never a
// half-written file.
type Store interface {
	// Load returns the latest snapshot. Returns ErrNoSnapshot if the backend
	// has never had a snapshot written.
	Load(ctx context.Context) (*filter.Filter, error)

	// Save persists f. The next successful Load anywhere must return the same
	// data (or a strictly newer snapshot, if multiple Save calls race).
	Save(ctx context.Context, f *filter.Filter) error
}

// LocalFile persists snapshots to a single local file. Save uses a temp
// file + atomic rename so concurrent Loads never see a partial write. This
// is the default Store when only Config.SnapshotPath is set.
type LocalFile struct {
	// Path is the snapshot file. Parent directories are created on demand.
	Path string
}

// Load reads the file. Returns ErrNoSnapshot if the file does not exist.
func (l LocalFile) Load(_ context.Context) (*filter.Filter, error) {
	f, err := os.Open(l.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoSnapshot
		}
		return nil, fmt.Errorf("store: open %s: %w", l.Path, err)
	}
	defer f.Close()
	return filter.ReadFrom(f)
}

// Save writes via <Path>.tmp + os.Rename for crash safety.
func (l LocalFile) Save(_ context.Context, f *filter.Filter) error {
	if err := os.MkdirAll(filepath.Dir(l.Path), 0o755); err != nil {
		return err
	}
	tmp := l.Path + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := f.WriteTo(out); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, l.Path)
}

// Memory is an in-process Store, useful for tests and ephemeral pods that
// don't need cross-restart persistence but still want the Manager.Save hook
// to fire (e.g. so they can hand the bytes to a custom uploader).
type Memory struct {
	data []byte
}

func (m *Memory) Load(_ context.Context) (*filter.Filter, error) {
	if len(m.data) == 0 {
		return nil, ErrNoSnapshot
	}
	return filter.ReadFrom(bytes.NewReader(m.data))
}

func (m *Memory) Save(_ context.Context, f *filter.Filter) error {
	var buf bytes.Buffer
	if _, err := f.WriteTo(&buf); err != nil {
		return err
	}
	m.data = buf.Bytes()
	return nil
}

// Bytes returns the currently-stored raw snapshot (or nil if none). Useful
// for tests inspecting what was persisted.
func (m *Memory) Bytes() []byte { return m.data }

// Encode is a helper for store implementations that work on raw bytes
// (HTTP, S3, BLOB columns). Returns f's snapshot bytes — the same format
// LocalFile writes to disk.
func Encode(f *filter.Filter) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := f.WriteTo(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Decode is the inverse of Encode. Hand bytes from your backend straight in.
func Decode(b []byte) (*filter.Filter, error) {
	return filter.ReadFrom(bytes.NewReader(b))
}

// Ensure io.Reader compatibility for future store impls.
var _ io.Reader = (*bytes.Reader)(nil)
