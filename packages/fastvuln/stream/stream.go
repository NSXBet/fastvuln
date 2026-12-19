// Package stream publishes fastvuln bundles and serves them to engines and
// local databases, over any Backend that can hold two kinds of object:
//
//	blobs     immutable, content-addressed by sha256; never overwritten. Each
//	          file of a bundle is one blob, compressed
//	pointer   current.json: which bundle is live, the blob of each of its
//	          files, its cursors, and when the publisher last confirmed it
//	          against OSV
//
// A file that is the same in two bundles is the same blob. A publish uploads
// only the files that changed, and a consumer downloads only the files it
// does not hold yet (ADR-0016).
//
// A publish writes the blobs first and the pointer last, so a reader that sees
// a pointer always finds its blobs. Rolling back is repointing at the files
// of an older bundle.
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

	"github.com/NSXBet/fastvuln/packages/fastvuln/datasource"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
)

// PointerFormatVersion is bumped when Pointer changes in a way a reader must
// understand. Version 2 names one blob per file of the bundle; version 1
// named the whole bundle as one tar. A reader refuses a newer pointer
// (ErrUnsupportedFormat) and cannot download from an older one
// (ErrOutdatedStream); a publisher still decodes an older one, to replace it.
const PointerFormatVersion = 2

// Pointer is current.json.
type Pointer struct {
	FormatVersion int `json:"format_version"`
	// Sha256 identifies the bundle: the sha256 of its manifest.json, which
	// records the sha256 of every other file.
	Sha256 string `json:"sha256"`
	// Size is the size of the bundle unpacked: the sum of its files.
	Size int64 `json:"size"`
	// Files are the files of the bundle, the manifest first, each with the
	// blob that stores it.
	Files []File `json:"files"`
	// BuiltAt, Shards and Cursors mirror the bundle's manifest.
	BuiltAt time.Time            `json:"built_at"`
	Shards  []string             `json:"shards"`
	Cursors map[string]time.Time `json:"cursors"`
	// PublishedAt is when the bundle became current.
	PublishedAt time.Time `json:"published_at"`
	// VerifiedAt is the last time a publisher run checked OSV and found the
	// bundle current — including runs that found nothing new. now -
	// VerifiedAt is how stale a verdict served from it can be; a run that
	// stops happening shows up here and nowhere else (a quiet ecosystem's
	// cursor stays old anyway).
	VerifiedAt time.Time `json:"verified_at"`
}

// File is one file of the live bundle.
type File struct {
	// Path is "manifest.json" or "<shard>/<file>".
	Path string `json:"path"`
	// Sha256 and Size describe the file's own bytes: what a consumer checks
	// after decompressing, and what it compares with the files it holds.
	Sha256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// Blob stores the file. An empty file has none.
	Blob *Blob `json:"blob,omitempty"`
}

// Blob is a stored object: a file of a bundle, compressed.
type Blob struct {
	// Sha256 is of the stored bytes: the blob's address in the backend.
	Sha256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// Encoding says how the bytes hold the file: EncodingZstd.
	Encoding string `json:"encoding"`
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
	// ErrIntegrity: a downloaded file doesn't match its pointer.
	ErrIntegrity = errors.New("stream: bundle does not match current.json")
	// ErrInvalidPointer: the pointer names a file that cannot belong to a
	// bundle, or a blob that is not a sha256. Nothing was downloaded.
	ErrInvalidPointer = errors.New("stream: current.json is not a valid pointer")
	// ErrBundleTooLarge means the pointer names a bundle bigger than
	// Store.MaxBundleSize, stored or unpacked; nothing was downloaded.
	ErrBundleTooLarge = errors.New("stream: bundle larger than Store.MaxBundleSize")
	// ErrUnsupportedFormat means the stream's pointer is in a newer format
	// than this build reads: update fastvuln.
	ErrUnsupportedFormat = errors.New("stream: pointer format is newer than this build reads (update fastvuln)")
	// ErrOutdatedStream means the stream was last published in an older
	// pointer format, which this build no longer downloads: publish it again
	// with this version (the next full build does), or read it with the
	// fastvuln that wrote it. The message keeps "older format": the
	// build-full workflow matches on it.
	ErrOutdatedStream = errors.New("stream: published in an older format than this build reads (publish it again with this version of fastvuln-build)")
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
	// PutBlob stores b, whose sha256 is sha, idempotently.
	PutBlob(ctx context.Context, sha string, b []byte) error
	// HasBlob reports whether the blob whose sha256 is sha is stored. Publish
	// asks before it reuses a blob of the live pointer: a lifecycle rule or a
	// registry garbage collection may have removed it since it was written,
	// and a pointer naming it would fail every sync.
	HasBlob(ctx context.Context, sha string) (bool, error)
	// GetBlob opens the blob whose sha256 is sha. The store checks its bytes.
	GetBlob(ctx context.Context, sha string) (io.ReadCloser, error)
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
	// download. It bounds both what is transferred (the blobs) and what is
	// written or held in memory (the files unpacked), and all of it comes
	// from the stream. Zero means DefaultMaxBundleSize.
	MaxBundleSize int64
}

// DefaultMaxBundleSize is Store.MaxBundleSize when zero: twice a bundle of
// every OSV ecosystem, distros included (~730 MB in 2026).
const DefaultMaxBundleSize int64 = 2 << 30

// maxManifestSize bounds the one file a reader always holds in memory.
const maxManifestSize = 4 << 20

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
	// Only a NEWER pointer is refused here: a consumer that doesn't
	// understand it keeps its snapshot (and its CheckedAt stops, which is the
	// alert). An older one still decodes, so a publisher with a newer format
	// can always replace it; refusing it would wedge the stream on every
	// format bump. Downloading from an older one is what fails (Reader).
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
	// Force skips the regression check — for a deliberate rollback — and
	// reuses no blob of the live pointer: every file is compressed and
	// stored again (a blob the backend still holds is not overwritten).
	Force bool
	// Compress, if set, replaces the built-in encoder: it returns data as one
	// Zstandard frame. The reference encoder at a high level packs the base
	// files a third smaller than the built-in one (ADR-0016). Publish decodes
	// whatever it returns, with the limits a consumer applies, before
	// uploading it.
	Compress func(ctx context.Context, data []byte) ([]byte, error)
	// Stored, if set, is called for each file this call stored a blob for:
	// the files the live bundle did not already have.
	Stored func(f File)
}

// Publish makes bundle the live one. The bundle must unpack (the same checks a
// consumer runs), may not move any shard's cursor backwards nor drop a shard of
// the live bundle unless Force is set, and becomes live only if the pointer is
// still the version this call read.
//
// Each file is stored as its own blob. A file the live bundle already has
// keeps its blob, once the backend confirms it still holds it: it is neither
// compressed nor uploaded again. A blob that went missing is stored again, so
// publishing repairs a stream whose blobs were deleted under it.
func (s *Store) Publish(ctx context.Context, bundle []byte, opts PublishOptions) (*Pointer, error) {
	manifest, files, err := fst.SplitBundle(bundle)
	if err != nil {
		return nil, fmt.Errorf("stream: refusing to publish a bundle that does not unpack: %w", err)
	}
	// Check each shard rather than treating a bundle label as provenance.
	osv := datasource.OSV()
	if manifest.Source != osv.Name || !osv.Redistributable {
		return nil, fmt.Errorf("stream: source %q is not approved for redistribution", manifest.Source)
	}
	if len(manifest.Shards) == 0 {
		return nil, fmt.Errorf("stream: cannot publish a bundle without OSV shards")
	}
	for _, shard := range manifest.Shards {
		if manifest.ShardMeta[shard].Provenance != fst.OSVShardProvenance {
			return nil, fmt.Errorf("stream: shard %q lacks OSV build provenance", shard)
		}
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

	// The live pointer's blobs by the sha256 of the file they hold: what
	// this publish may reuse, each only once the backend confirms it is
	// still there. The pointer says what was stored, not what still is.
	live := map[string]*Blob{}
	if cur != nil && !opts.Force {
		for _, f := range cur.Files {
			if f.Blob != nil && f.Blob.Encoding == EncodingZstd {
				live[f.Sha256] = f.Blob
			}
		}
	}
	// Blobs this call confirmed or stored, by the same key.
	stored := map[string]*Blob{}
	now := s.now()
	shards := append([]string(nil), manifest.Shards...)
	sort.Strings(shards)
	p := &Pointer{
		FormatVersion: PointerFormatVersion,
		Sha256:        files[0].Sha256,
		Files:         make([]File, 0, len(files)),
		BuiltAt:       manifest.BuiltAt.UTC(),
		Shards:        shards,
		Cursors:       manifest.Cursors,
		PublishedAt:   now,
		VerifiedAt:    now,
	}
	for _, f := range files {
		pf := File{Path: f.Path, Sha256: f.Sha256, Size: int64(len(f.Data))}
		p.Size += pf.Size
		if len(f.Data) > 0 {
			blob := stored[f.Sha256]
			if blob == nil {
				if blob, err = s.reuseOrPut(ctx, f, live[f.Sha256], opts); err != nil {
					return nil, err
				}
				stored[f.Sha256] = blob
			}
			pf.Blob = blob
		}
		p.Files = append(p.Files, pf)
	}
	if err := s.PutPointer(ctx, p, version); err != nil {
		return nil, err
	}
	return p, nil
}

// reuseOrPut returns prev, a blob of the live pointer holding f, if the
// backend still has it, and otherwise stores f anew.
func (s *Store) reuseOrPut(ctx context.Context, f fst.File, prev *Blob, opts PublishOptions) (*Blob, error) {
	if prev != nil {
		ok, err := s.Backend.HasBlob(ctx, prev.Sha256)
		if err != nil {
			return nil, err
		}
		if ok {
			return prev, nil
		}
	}
	return s.putBlob(ctx, f, opts)
}

// putBlob compresses one file and stores it.
func (s *Store) putBlob(ctx context.Context, f fst.File, opts PublishOptions) (*Blob, error) {
	var z []byte
	var err error
	if opts.Compress != nil {
		z, err = opts.Compress(ctx, f.Data)
	} else {
		z, err = compress(f.Data)
	}
	if err != nil {
		return nil, fmt.Errorf("stream: compress %s: %w", f.Path, err)
	}
	blob := &Blob{Sha256: sha256Hex(z), Size: int64(len(z)), Encoding: EncodingZstd}
	// What a consumer will do with it, before it is published: a blob that
	// does not decode back to the file would fail every sync.
	pf := File{Path: f.Path, Sha256: f.Sha256, Size: int64(len(f.Data)), Blob: blob}
	if _, err := readBlob(io.NopCloser(bytes.NewReader(z)), &pf, io.Discard); err != nil {
		return nil, fmt.Errorf("stream: refusing to publish a blob that does not decode: %w", err)
	}
	if err := s.Backend.PutBlob(ctx, blob.Sha256, z); err != nil {
		return nil, err
	}
	if opts.Stored != nil {
		opts.Stored(pf)
	}
	return blob, nil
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
	if cur.FormatVersion < PointerFormatVersion {
		// Writing it back would turn it into a pointer of this format with no files.
		return nil, fmt.Errorf("%s: %w: current.json format %d", s.Backend, ErrOutdatedStream, cur.FormatVersion)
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

// Download returns the live pointer and its bundle as a tarball, verified
// against it.
func (s *Store) Download(ctx context.Context) (*Pointer, []byte, error) {
	p, _, err := s.Current(ctx)
	if err != nil {
		return nil, nil, err
	}
	b, err := s.Fetch(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	return p, b, nil
}

// Fetch downloads every file of the bundle p names, verified against it, and
// returns them as the bundle's tarball, in memory. A consumer that keeps the
// previous bundle uses Reader instead, and downloads only what changed.
func (s *Store) Fetch(ctx context.Context, p *Pointer) ([]byte, error) {
	files, err := s.fetchFiles(ctx, p)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := fst.JoinBundle(&out, files); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// fetchFiles downloads every file of the bundle p names, verified against it:
// the manifest first, then every shard's files in manifest order.
func (s *Store) fetchFiles(ctx context.Context, p *Pointer) ([]fst.File, error) {
	r, err := s.Reader(p)
	if err != nil {
		return nil, err
	}
	body, err := r.Manifest(ctx)
	if err != nil {
		return nil, err
	}
	manifest, err := fst.ParseManifest(body) // Manifest parsed it once already
	if err != nil {
		return nil, manifestErr(s.Backend, err)
	}
	refs := manifest.Files()
	files := make([]fst.File, 0, 1+len(refs))
	files = append(files, fst.File{Path: fst.ManifestPath, Sha256: p.Sha256, Data: body})
	for _, ref := range refs {
		var buf bytes.Buffer
		// Sized as the pointer declares (Reader bounded it by
		// MaxBundleSize; File refuses a byte more): one allocation per
		// file, not a doubling series that leaves up to half unused.
		if n := r.files[ref.Path].Size; n > 0 && n <= maxInt {
			buf.Grow(int(n))
		}
		if err := r.File(ctx, ref.Path, &buf); err != nil {
			return nil, err
		}
		files = append(files, fst.File{Path: ref.Path, Sha256: ref.Sha256, Data: buf.Bytes()})
	}
	return files, nil
}

// maxInt is the largest int, as an int64, on this platform.
const maxInt = int64(^uint(0) >> 1)

// Reader reads the files of one bundle and counts what it transfers. It is
// not safe for concurrent use.
type Reader struct {
	store *Store
	files map[string]*File
	bytes int64
	blobs int
}

// Reader starts reading the bundle p names, after checking p itself: its
// format, that every path can belong to a bundle, that every blob is named by
// a sha256 in an encoding this build reads, and that neither the blobs nor the
// files unpacked add up to more than MaxBundleSize. Nothing is downloaded yet.
func (s *Store) Reader(p *Pointer) (*Reader, error) {
	if p.FormatVersion < PointerFormatVersion {
		return nil, fmt.Errorf("%s: %w: current.json format %d", s.Backend, ErrOutdatedStream, p.FormatVersion)
	}
	limit := s.MaxBundleSize
	if limit <= 0 {
		limit = DefaultMaxBundleSize
	}
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%s: %w: %s", s.Backend, ErrInvalidPointer, fmt.Sprintf(format, args...))
	}
	files := make(map[string]*File, len(p.Files))
	// What is left of the limit for the files and for the blobs. Counted
	// down, so a sum of hostile sizes cannot wrap.
	tooLarge := fmt.Errorf("%w: %s: more than %d bytes", ErrBundleTooLarge, s.Backend, limit)
	sizeLeft, storedLeft := limit, limit
	for i := range p.Files {
		f := &p.Files[i]
		if !fst.ValidFilePath(f.Path) {
			return nil, invalid("%q is not a file of a bundle", f.Path)
		}
		if files[f.Path] != nil {
			return nil, invalid("%s is listed twice", f.Path)
		}
		if !isSha256(f.Sha256) || f.Size < 0 {
			return nil, invalid("%s: sha256 %q, size %d", f.Path, f.Sha256, f.Size)
		}
		if f.Size > sizeLeft {
			return nil, tooLarge
		}
		sizeLeft -= f.Size
		if b := f.Blob; b != nil {
			if !isSha256(b.Sha256) || b.Size <= 0 {
				return nil, invalid("%s: blob sha256 %q, size %d", f.Path, b.Sha256, b.Size)
			}
			if b.Encoding != EncodingZstd {
				return nil, fmt.Errorf("%s: %w: %s is stored as %q", s.Backend, ErrUnsupportedFormat, f.Path, b.Encoding)
			}
			if b.Size > storedLeft {
				return nil, tooLarge
			}
			storedLeft -= b.Size
		} else if f.Size != 0 {
			return nil, invalid("%s: %d bytes and no blob", f.Path, f.Size)
		}
		files[f.Path] = f
	}
	m := files[fst.ManifestPath]
	if m == nil || m.Sha256 != p.Sha256 {
		return nil, invalid("no %s with the bundle's sha256 %s", fst.ManifestPath, p.Sha256)
	}
	if m.Size > maxManifestSize {
		return nil, fmt.Errorf("%w: %s: %s is %d bytes", ErrBundleTooLarge, s.Backend, fst.ManifestPath, m.Size)
	}
	return &Reader{store: s, files: files}, nil
}

// Manifest downloads the bundle's manifest.json, verified against the
// pointer, and checks that the two agree on every other file: each file the
// manifest names is in the pointer, with the sha256 the manifest gives it.
//
// The check is here, before any other file is read, because a consumer that
// reuses files it already holds never asks the pointer about them: a pointer
// that drops a file or names another hash for it would otherwise pass for
// every file the consumer did not download.
func (r *Reader) Manifest(ctx context.Context) ([]byte, error) {
	var buf bytes.Buffer
	if err := r.File(ctx, fst.ManifestPath, &buf); err != nil {
		return nil, err
	}
	m, err := fst.ParseManifest(buf.Bytes())
	if err != nil {
		return nil, manifestErr(r.store.Backend, err)
	}
	for _, ref := range m.Files() {
		f := r.files[ref.Path]
		if f == nil {
			return nil, fmt.Errorf("%s: %w: the bundle's manifest names %s, current.json does not", r.store.Backend, ErrIntegrity, ref.Path)
		}
		if f.Sha256 != ref.Sha256 {
			return nil, fmt.Errorf("%s: %w: %s is %s in the manifest, %s in current.json", r.store.Backend, ErrIntegrity, ref.Path, ref.Sha256, f.Sha256)
		}
	}
	return buf.Bytes(), nil
}

// File downloads one file of the bundle into w, decompressed. An error means
// the bytes written must be discarded: the file is checked against the
// pointer's size and sha256 as it streams, so the verdict comes at the end.
func (r *Reader) File(ctx context.Context, path string, w io.Writer) error {
	f := r.files[path]
	if f == nil {
		return fmt.Errorf("%s: %w: the bundle's manifest names %s, current.json does not", r.store.Backend, ErrIntegrity, path)
	}
	if f.Blob == nil {
		if f.Sha256 != emptySha256 {
			return fmt.Errorf("%s: %w: %s is empty, pointer says sha256 %s", r.store.Backend, ErrIntegrity, path, f.Sha256)
		}
		return nil
	}
	rc, err := r.store.Backend.GetBlob(ctx, f.Blob.Sha256)
	if err != nil {
		return err
	}
	n, err := readBlob(rc, f, w)
	r.bytes += n
	r.blobs++
	if err != nil {
		return fmt.Errorf("%s: %w", r.store.Backend, err)
	}
	return nil
}

// Bytes is how many stored (compressed) bytes the reader has transferred.
func (r *Reader) Bytes() int64 { return r.bytes }

// Blobs is how many blobs the reader has requested.
func (r *Reader) Blobs() int { return r.blobs }

// readBlob decompresses the blob of f from rc into w and checks both sides:
// the stored bytes against the blob's size and sha256, the file against its
// own. Neither side is read past its declared size, so a blob that claims a
// megabyte cannot unpack into a full disk. It returns the stored bytes read.
func readBlob(rc io.ReadCloser, f *File, w io.Writer) (int64, error) {
	defer rc.Close()
	stored := sha256.New()
	in := &countReader{r: io.TeeReader(io.LimitReader(rc, f.Blob.Size+1), stored)}
	zr, err := decompress(in)
	if err != nil {
		return 0, err
	}
	defer zr.Close()
	file := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, file), io.LimitReader(zr, f.Size+1))
	if err != nil {
		return in.n, fmt.Errorf("%w: %s: %w", ErrIntegrity, f.Path, err)
	}
	if n > f.Size {
		return in.n, fmt.Errorf("%w: %s decompresses past the %d bytes the pointer declares", ErrIntegrity, f.Path, f.Size)
	}
	// The decoder stops at the end of the frame; whatever follows is still
	// part of the blob and of its hash.
	if _, err := io.Copy(io.Discard, in); err != nil {
		return in.n, fmt.Errorf("%w: %s: %w", ErrIntegrity, f.Path, err)
	}
	if got := hex.EncodeToString(stored.Sum(nil)); in.n != f.Blob.Size || got != f.Blob.Sha256 {
		return in.n, fmt.Errorf("%w: blob of %s is %d bytes sha256 %s, pointer says %d bytes %s",
			ErrIntegrity, f.Path, in.n, got, f.Blob.Size, f.Blob.Sha256)
	}
	if got := hex.EncodeToString(file.Sum(nil)); n != f.Size || got != f.Sha256 {
		return in.n, fmt.Errorf("%w: %s is %d bytes sha256 %s, pointer says %d bytes %s",
			ErrIntegrity, f.Path, n, got, f.Size, f.Sha256)
	}
	return in.n, nil
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// emptySha256 is the sha256 of no bytes.
const emptySha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// isSha256 reports whether s is a sha256 in lowercase hex. Blob names become
// object keys and URL paths: nothing else may reach a backend.
func isSha256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// manifestErr reports a bundle in an older format as ErrOutdatedStream, so a
// publisher replaces it after a format bump instead of failing on it.
func manifestErr(backend Backend, err error) error {
	if errors.Is(err, fst.ErrOlderFormat) {
		return fmt.Errorf("%s: %w: %w", backend, ErrOutdatedStream, err)
	}
	return fmt.Errorf("%s: %w", backend, err)
}
