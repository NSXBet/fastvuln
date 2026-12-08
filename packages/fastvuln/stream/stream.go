// Package stream publishes fastvuln bundles and serves them to engines,
// over any Backend that can hold two kinds of object:
//
//	bundles   immutable, content-addressed by sha256; never overwritten
//	pointer   current.json: which bundle is live, its cursors, and when the
//	          publisher last confirmed it against OSV
//
// A publish writes the bundle first and the pointer last, so a reader that sees
// a pointer always finds its bundle. Rolling back is repointing at an older
// bundle.
//
// Every pointer write is conditional on the pointer version the publisher read,
// so two publishers racing — a scheduled delta and a manual full — cannot
// silently overwrite each other: the loser gets ErrConcurrentPublish and its
// run fails. How strong that guarantee is depends on the backend: S3 makes it
// atomic (If-Match); an OCI registry has no conditional write, so it is
// checked just before the write (see stream/oci) and the workflows' shared
// concurrency group carries the rest.
package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
)

// PointerFormatVersion is bumped when Pointer gains fields a reader must
// understand. Changes must stay additive: readers accept any version up to
// their own (see decodePointer).
const PointerFormatVersion = 1

// Pointer is current.json.
type Pointer struct {
	FormatVersion int `json:"format_version"`
	// Key is where the backend keeps the live bundle; Sha256 and Size describe
	// its bytes.
	Key    string `json:"key"`
	Sha256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// BuiltAt, Shards and Cursors mirror the bundle's manifest.
	BuiltAt time.Time            `json:"built_at"`
	Shards  []string             `json:"shards"`
	Cursors map[string]time.Time `json:"cursors"`
	// PublishedAt is when Key became current.
	PublishedAt time.Time `json:"published_at"`
	// VerifiedAt is the last time a publisher run checked OSV and found Key
	// current — including runs that found nothing new. now - VerifiedAt is how
	// stale a verdict served from Key can be; a run that stops happening shows
	// up here and nowhere else (a quiet ecosystem's cursor stays old anyway).
	VerifiedAt time.Time `json:"verified_at"`
}

// Errors returned by the store and its backends.
var (
	// ErrNoPointer: nothing has been published to this stream yet. The message
	// keeps "no current.json": the build-full workflow matches on it.
	ErrNoPointer = errors.New("stream: nothing published yet (no current.json)")
	// ErrNotModified: a backend's answer to GetPointer when the pointer is
	// still the version the caller named.
	ErrNotModified = errors.New("stream: pointer not modified")
	// ErrRegression: the bundle would move a shard's cursor backwards or drop
	// a shard. Publishing it would un-learn advisories the live bundle has.
	ErrRegression = errors.New("stream: bundle is older than, or drops shards of, the live one")
	// ErrConcurrentPublish: the pointer changed between read and write.
	ErrConcurrentPublish = errors.New("stream: current.json changed concurrently")
	// ErrIntegrity: the downloaded bundle doesn't match its pointer.
	ErrIntegrity = errors.New("stream: bundle does not match current.json")
	// ErrBundleTooLarge means the pointer names a bundle bigger than
	// Store.MaxBundleSize; nothing was downloaded.
	ErrBundleTooLarge = errors.New("stream: bundle larger than Store.MaxBundleSize")
	// ErrUnsupportedFormat means the stream's pointer is in a newer format
	// than this build reads: update fastvuln.
	ErrUnsupportedFormat = errors.New("stream: pointer format is newer than this build reads (update fastvuln)")
)

// Backend holds one bundle stream. Implementations: stream/oci (GHCR or any OCI registry) and stream/s3.
type Backend interface {
	// GetPointer returns the pointer's bytes and an opaque version. When
	// ifNoneMatch is non-empty and still the current version it returns
	// ErrNotModified; when nothing was published, ErrNoPointer.
	GetPointer(ctx context.Context, ifNoneMatch string) (body []byte, version string, err error)
	// PutPointer replaces the pointer with body only if its version is still
	// version ("" = there was none), else ErrConcurrentPublish. p is body
	// decoded, for backends that need its fields.
	PutPointer(ctx context.Context, body []byte, p *Pointer, version string) error
	// PutBundle stores b, whose sha256 is sha, idempotently, and returns the
	// key the pointer will name.
	PutBundle(ctx context.Context, sha string, b []byte) (key string, err error)
	// GetBundle opens the bundle p names. The store checks its bytes.
	GetBundle(ctx context.Context, p *Pointer) (io.ReadCloser, error)
	// String names the stream in messages, e.g. "s3://bucket/prefix".
	String() string
}

// Store is one bundle stream.
type Store struct {
	Backend Backend
	// Now is the clock (tests); nil means time.Now.
	Now func() time.Time
	// VerifyEvery is the least time between two verified_at renewals:
	// Verified leaves a pointer verified more recently untouched. Every
	// pointer write is a new manifest in an OCI registry, so renewing on
	// every 10-minute run piles up ~144 untagged versions a day for a
	// freshness signal consumers judge in hours. Zero renews every time.
	VerifyEvery time.Duration
	// MaxBundleSize refuses a pointer naming a bigger bundle before any
	// download: Fetch holds the bundle in memory, and the size comes from
	// the stream. Zero means DefaultMaxBundleSize.
	MaxBundleSize int64
}

// DefaultMaxBundleSize is Store.MaxBundleSize when zero: twice a bundle of
// every OSV ecosystem, distros included (~730 MB in 2026).
const DefaultMaxBundleSize int64 = 2 << 30

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Current returns the live pointer and its version, or ErrNoPointer.
func (s *Store) Current(ctx context.Context) (*Pointer, string, error) {
	p, version, _, err := s.getPointer(ctx, "")
	return p, version, err
}

// Poll is Current for a consumer that already holds the pointer at version:
// notModified reports it unchanged, without transferring it where the backend
// can tell (an S3 ETag, an OCI manifest digest). An empty version always reads.
func (s *Store) Poll(ctx context.Context, version string) (p *Pointer, newVersion string, notModified bool, err error) {
	return s.getPointer(ctx, version)
}

// Fetch downloads the bundle p names, verified against it.
func (s *Store) Fetch(ctx context.Context, p *Pointer) ([]byte, error) {
	return s.getBundle(ctx, p)
}

// getPointer reads the pointer; with ifNoneMatch set, notModified reports that
// it is still that version.
func (s *Store) getPointer(ctx context.Context, ifNoneMatch string) (p *Pointer, version string, notModified bool, err error) {
	body, version, err := s.Backend.GetPointer(ctx, ifNoneMatch)
	if errors.Is(err, ErrNotModified) {
		return nil, ifNoneMatch, true, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	p, err = decodePointer(body)
	if err != nil {
		return nil, "", false, fmt.Errorf("%s: %w", s.Backend, err)
	}
	return p, version, false, nil
}

func decodePointer(body []byte) (*Pointer, error) {
	var p Pointer
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("decode current.json: %w", err)
	}
	// Only a NEWER pointer is refused: a consumer that doesn't understand it
	// keeps its snapshot (and its CheckedAt stops, which is the alert). An
	// older one stays readable — pointer changes are additive — so a
	// publisher with a newer format can always replace it; refusing it would
	// wedge the stream on every format bump.
	if p.FormatVersion < 1 {
		return nil, fmt.Errorf("current.json: format version %d", p.FormatVersion)
	}
	if p.FormatVersion > PointerFormatVersion {
		return nil, fmt.Errorf("%w: current.json format %d, this build reads ≤ %d", ErrUnsupportedFormat, p.FormatVersion, PointerFormatVersion)
	}
	return &p, nil
}

// PutPointer writes p conditionally on version, the one the caller read ("" =
// there was none). Publish and Verified are the normal ways to move the
// pointer; this is for tests and tooling.
func (s *Store) PutPointer(ctx context.Context, p *Pointer, version string) error {
	body, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return s.Backend.PutPointer(ctx, body, p, version)
}

// PublishOptions tunes Publish.
type PublishOptions struct {
	// Force skips the regression check — for a deliberate rollback.
	Force bool
}

// Publish makes bundle the live one. The bundle must unpack (the same checks a
// consumer runs), may not move any shard's cursor backwards nor drop a shard of
// the live bundle unless Force is set, and becomes live only if the pointer is
// still the version this call read.
func (s *Store) Publish(ctx context.Context, bundle []byte, opts PublishOptions) (*Pointer, error) {
	manifest, _, err := fst.UnpackBundle(bytes.NewReader(bundle))
	if err != nil {
		return nil, fmt.Errorf("stream: refusing to publish a bundle that does not unpack: %w", err)
	}
	cur, version, err := s.Current(ctx)
	if err != nil && !errors.Is(err, ErrNoPointer) {
		return nil, err
	}
	if cur != nil && !opts.Force {
		if err := checkProgress(cur, manifest); err != nil {
			return nil, err
		}
	}

	sum := sha256.Sum256(bundle)
	sha := hex.EncodeToString(sum[:])
	key, err := s.Backend.PutBundle(ctx, sha, bundle)
	if err != nil {
		return nil, err
	}

	now := s.now()
	shards := append([]string(nil), manifest.Shards...)
	sort.Strings(shards)
	p := &Pointer{
		FormatVersion: PointerFormatVersion,
		Key:           key,
		Sha256:        sha,
		Size:          int64(len(bundle)),
		BuiltAt:       manifest.BuiltAt.UTC(),
		Shards:        shards,
		Cursors:       manifest.Cursors,
		PublishedAt:   now,
		VerifiedAt:    now,
	}
	if err := s.PutPointer(ctx, p, version); err != nil {
		return nil, err
	}
	return p, nil
}

// checkProgress refuses a manifest that knows less than the live pointer.
func checkProgress(cur *Pointer, m *fst.Manifest) error {
	have := map[string]bool{}
	for _, sh := range m.Shards {
		have[sh] = true
	}
	for _, sh := range cur.Shards {
		if !have[sh] {
			return fmt.Errorf("%w: shard %q is live but missing from the bundle", ErrRegression, sh)
		}
		if m.Cursors[sh].Before(cur.Cursors[sh]) {
			return fmt.Errorf("%w: shard %q cursor %s is older than the live %s",
				ErrRegression, sh, m.Cursors[sh].Format(time.RFC3339Nano), cur.Cursors[sh].Format(time.RFC3339Nano))
		}
	}
	return nil
}

// Verified records that a publisher run checked OSV and found the live bundle
// current (nothing to apply). sha256 must be the bundle the run started from,
// so a run that raced a newer publish cannot vouch for the newer bundle.
func (s *Store) Verified(ctx context.Context, sha string) (*Pointer, error) {
	cur, version, err := s.Current(ctx)
	if err != nil {
		return nil, err
	}
	if cur.Sha256 != sha {
		return nil, fmt.Errorf("%w: live bundle is %s, run started from %s", ErrConcurrentPublish, cur.Sha256, sha)
	}
	now := s.now()
	if s.VerifyEvery > 0 && now.Sub(cur.VerifiedAt) < s.VerifyEvery {
		return cur, nil
	}
	cur.VerifiedAt = now
	if err := s.PutPointer(ctx, cur, version); err != nil {
		return nil, err
	}
	return cur, nil
}

// Download returns the live pointer and its bundle, verified against it.
func (s *Store) Download(ctx context.Context) (*Pointer, []byte, error) {
	p, _, err := s.Current(ctx)
	if err != nil {
		return nil, nil, err
	}
	b, err := s.getBundle(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	return p, b, nil
}

func (s *Store) getBundle(ctx context.Context, p *Pointer) ([]byte, error) {
	limit := s.MaxBundleSize
	if limit <= 0 {
		limit = DefaultMaxBundleSize
	}
	if p.Size < 0 || p.Size > limit {
		return nil, fmt.Errorf("%w: %s: pointer says %d bytes, limit %d", ErrBundleTooLarge, p.Key, p.Size, limit)
	}
	rc, err := s.Backend.GetBundle(ctx, p)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, p.Size+1))
	if err != nil {
		return nil, fmt.Errorf("%s: read %s: %w", s.Backend, p.Key, err)
	}
	sum := sha256.Sum256(b)
	if int64(len(b)) != p.Size || hex.EncodeToString(sum[:]) != p.Sha256 {
		return nil, fmt.Errorf("%w: %s is %d bytes sha256 %x, pointer says %d bytes %s",
			ErrIntegrity, p.Key, len(b), sum, p.Size, p.Sha256)
	}
	return b, nil
}
