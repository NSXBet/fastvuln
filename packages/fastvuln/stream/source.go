package stream

import (
	"bytes"
	"context"
	"io"
	"sync"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
)

// Source is an fst.BundleSource reading the live bundle. Each Fetch costs one
// conditional read of the pointer; the bundle itself is downloaded only when
// the pointer names a different one, and then whole (every file, compressed):
// an engine in memory keeps no copy of the files to reuse. It is also an
// fst.FilesSource, so the engine loads the files as downloaded, without a
// tarball in between.
type Source struct {
	Store *Store

	mu sync.Mutex
	// committed: what the engine has loaded. pending: what the last Fetch
	// returned, promoted by Ack(true).
	committed, pending sourceState
}

type sourceState struct {
	version    string
	sha        string
	verifiedAt time.Time
}

var (
	_ fst.BundleSource       = (*Source)(nil)
	_ fst.FetchAcker         = (*Source)(nil)
	_ fst.FilesSource        = (*Source)(nil)
	_ fst.VerifiedAtReporter = (*Source)(nil)
)

// Fetch implements fst.BundleSource.
func (src *Source) Fetch(ctx context.Context) (io.ReadCloser, error) {
	files, err := src.fetch(ctx)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := fst.JoinBundle(&out, files); err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(out.Bytes())), nil
}

// FetchFiles implements fst.FilesSource.
func (src *Source) FetchFiles(ctx context.Context) (map[string][]byte, error) {
	files, err := src.fetch(ctx)
	if err != nil {
		return nil, err
	}
	byPath := make(map[string][]byte, len(files))
	for _, f := range files {
		byPath[f.Path] = f.Data
	}
	return byPath, nil
}

// fetch downloads the live bundle's files if the pointer names a bundle the
// engine has not loaded, else returns fst.ErrNotModified.
func (src *Source) fetch(ctx context.Context) ([]fst.File, error) {
	src.mu.Lock()
	committed := src.committed
	src.mu.Unlock()

	p, version, notModified, err := src.Store.getPointer(ctx, committed.version)
	if err != nil {
		return nil, err
	}
	if notModified {
		src.setPending(committed)
		return nil, fst.ErrNotModified
	}
	next := sourceState{version: version, sha: p.Sha256, verifiedAt: p.VerifiedAt}
	if p.Sha256 == committed.sha {
		// Only verified_at moved: same bundle, fresher evidence.
		src.setPending(next)
		return nil, fst.ErrNotModified
	}
	files, err := src.Store.fetchFiles(ctx, p)
	if err != nil {
		return nil, err
	}
	src.setPending(next)
	return files, nil
}

func (src *Source) setPending(st sourceState) {
	src.mu.Lock()
	src.pending = st
	src.mu.Unlock()
}

// Ack implements fst.FetchAcker: only a bundle the engine actually loaded is
// remembered as "have it", so a failed load is retried on the next refresh.
func (src *Source) Ack(loaded bool) {
	src.mu.Lock()
	defer src.mu.Unlock()
	if loaded {
		src.committed = src.pending
	}
	src.pending = sourceState{}
}

// VerifiedAt implements fst.VerifiedAtReporter for the loaded bundle.
func (src *Source) VerifiedAt() time.Time {
	src.mu.Lock()
	defer src.mu.Unlock()
	return src.committed.verifiedAt
}
