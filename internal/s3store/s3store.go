// Package s3store publishes fastvuln bundles to S3 and serves them to engines.
//
// Layout under Prefix:
//
//	bundles/<sha256>.tar   immutable, content-addressed; never overwritten
//	current.json           the Pointer: which bundle is live, its cursors, and
//	                       when the publisher last confirmed it against OSV
//
// A publish writes the bundle first and the pointer last, so a reader that sees
// a pointer always finds its bundle (S3 is strongly read-after-write
// consistent). Rolling back is repointing current.json at an older bundle.
//
// Every pointer write is conditional on the pointer the publisher read
// (If-Match on its ETag, or If-None-Match: * when there was none), so two
// publishers racing — a scheduled delta and a manual full — cannot silently
// overwrite each other: the loser gets ErrConcurrentPublish and its run fails.
package s3store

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
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"github.com/NSXBet/fastvuln/internal/fst"
)

// API is the subset of *s3.Client the store uses.
type API interface {
	GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	PutObject(ctx context.Context, in *s3.PutObjectInput, opts ...func(*s3.Options)) (*s3.PutObjectOutput, error)
}

// PointerFormatVersion is bumped when Pointer gains fields a reader must
// understand. Changes must stay additive: readers accept any version up to
// their own (see getPointer).
const PointerFormatVersion = 1

// Pointer is current.json.
type Pointer struct {
	FormatVersion int `json:"format_version"`
	// Key is the live bundle's object key; Sha256 and Size describe its bytes.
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

// Errors returned by the store.
var (
	// ErrNoPointer: nothing has been published under Prefix yet.
	ErrNoPointer = errors.New("s3store: no current.json")
	// ErrRegression: the bundle would move a shard's cursor backwards or drop
	// a shard. Publishing it would un-learn advisories the live bundle has.
	ErrRegression = errors.New("s3store: bundle is older than, or drops shards of, the live one")
	// ErrConcurrentPublish: current.json changed between read and write.
	ErrConcurrentPublish = errors.New("s3store: current.json changed concurrently")
	// ErrIntegrity: the downloaded bundle doesn't match its pointer.
	ErrIntegrity = errors.New("s3store: bundle does not match current.json")
)

// Store is one bundle stream in one bucket.
type Store struct {
	API    API
	Bucket string
	// Prefix is prepended to every key, e.g. "fastvuln/v3". No trailing slash.
	Prefix string
	// Now is the clock (tests); nil means time.Now.
	Now func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Store) key(rel string) string {
	if s.Prefix == "" {
		return rel
	}
	return strings.TrimSuffix(s.Prefix, "/") + "/" + rel
}

func (s *Store) pointerKey() string { return s.key("current.json") }

// Current returns the live pointer and its ETag, or ErrNoPointer.
func (s *Store) Current(ctx context.Context) (*Pointer, string, error) {
	p, etag, _, err := s.getPointer(ctx, "")
	return p, etag, err
}

// getPointer reads current.json; with ifNoneMatch set, notModified reports a 304.
func (s *Store) getPointer(ctx context.Context, ifNoneMatch string) (p *Pointer, etag string, notModified bool, err error) {
	in := &s3.GetObjectInput{Bucket: &s.Bucket, Key: aws.String(s.pointerKey())}
	if ifNoneMatch != "" {
		in.IfNoneMatch = aws.String(ifNoneMatch)
	}
	out, err := s.API.GetObject(ctx, in)
	if err != nil {
		switch apiCode(err) {
		case "NoSuchKey", "NotFound":
			return nil, "", false, ErrNoPointer
		case "NotModified":
			return nil, ifNoneMatch, true, nil
		}
		return nil, "", false, fmt.Errorf("s3store: get %s: %w", s.pointerKey(), err)
	}
	defer out.Body.Close()
	body, err := io.ReadAll(io.LimitReader(out.Body, 1<<20))
	if err != nil {
		return nil, "", false, fmt.Errorf("s3store: read %s: %w", s.pointerKey(), err)
	}
	var ptr Pointer
	if err := json.Unmarshal(body, &ptr); err != nil {
		return nil, "", false, fmt.Errorf("s3store: decode %s: %w", s.pointerKey(), err)
	}
	// Only a NEWER pointer is refused: a consumer that doesn't understand it
	// keeps its snapshot (and its CheckedAt stops, which is the alert). An
	// older one stays readable — pointer changes are additive — so a
	// publisher with a newer format can always replace it; refusing it would
	// wedge the stream on every format bump.
	if ptr.FormatVersion > PointerFormatVersion || ptr.FormatVersion < 1 {
		return nil, "", false, fmt.Errorf("s3store: %s format %d, this build reads ≤ %d", s.pointerKey(), ptr.FormatVersion, PointerFormatVersion)
	}
	return &ptr, aws.ToString(out.ETag), false, nil
}

// putPointer writes current.json conditionally on the version the caller read
// (etag == "" means "there was none").
func (s *Store) putPointer(ctx context.Context, p *Pointer, etag string) error {
	body, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	in := &s3.PutObjectInput{
		Bucket:       &s.Bucket,
		Key:          aws.String(s.pointerKey()),
		Body:         bytes.NewReader(body),
		ContentType:  aws.String("application/json"),
		CacheControl: aws.String("no-cache"),
	}
	if etag == "" {
		in.IfNoneMatch = aws.String("*")
	} else {
		in.IfMatch = aws.String(etag)
	}
	if _, err := s.API.PutObject(ctx, in); err != nil {
		if c := apiCode(err); c == "PreconditionFailed" || c == "ConditionalRequestConflict" {
			return ErrConcurrentPublish
		}
		return fmt.Errorf("s3store: put %s: %w", s.pointerKey(), err)
	}
	return nil
}

// PublishOptions tunes Publish.
type PublishOptions struct {
	// Force skips the regression check — for a deliberate rollback.
	Force bool
}

// Publish makes bundle the live one. The bundle must unpack (the same checks a
// consumer runs), may not move any shard's cursor backwards nor drop a shard of
// the live bundle unless Force is set, and becomes live only if current.json is
// still the version this call read.
func (s *Store) Publish(ctx context.Context, bundle []byte, opts PublishOptions) (*Pointer, error) {
	manifest, _, err := fst.UnpackBundle(bytes.NewReader(bundle))
	if err != nil {
		return nil, fmt.Errorf("s3store: refusing to publish a bundle that does not unpack: %w", err)
	}
	cur, etag, err := s.Current(ctx)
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
	key := s.key("bundles/" + sha + ".tar")
	_, err = s.API.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      &s.Bucket,
		Key:         &key,
		Body:        bytes.NewReader(bundle),
		ContentType: aws.String("application/x-tar"),
		IfNoneMatch: aws.String("*"), // content-addressed: an existing key already holds these bytes
	})
	if err != nil && apiCode(err) != "PreconditionFailed" {
		return nil, fmt.Errorf("s3store: put %s: %w", key, err)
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
	if err := s.putPointer(ctx, p, etag); err != nil {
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
	cur, etag, err := s.Current(ctx)
	if err != nil {
		return nil, err
	}
	if cur.Sha256 != sha {
		return nil, fmt.Errorf("%w: live bundle is %s, run started from %s", ErrConcurrentPublish, cur.Sha256, sha)
	}
	cur.VerifiedAt = s.now()
	if err := s.putPointer(ctx, cur, etag); err != nil {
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
	out, err := s.API.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.Bucket, Key: &p.Key})
	if err != nil {
		return nil, fmt.Errorf("s3store: get %s: %w", p.Key, err)
	}
	defer out.Body.Close()
	b, err := io.ReadAll(io.LimitReader(out.Body, p.Size+1))
	if err != nil {
		return nil, fmt.Errorf("s3store: read %s: %w", p.Key, err)
	}
	sum := sha256.Sum256(b)
	if int64(len(b)) != p.Size || hex.EncodeToString(sum[:]) != p.Sha256 {
		return nil, fmt.Errorf("%w: %s is %d bytes sha256 %x, pointer says %d bytes %s",
			ErrIntegrity, p.Key, len(b), sum, p.Size, p.Sha256)
	}
	return b, nil
}

// Source is an fst.BundleSource reading the live bundle. Each Fetch costs one
// conditional GET of current.json; the bundle itself is downloaded only when
// the pointer names a different one.
type Source struct {
	Store *Store

	mu sync.Mutex
	// committed: what the engine has loaded. pending: what the last Fetch
	// returned, promoted by Ack(true).
	committed, pending sourceState
}

type sourceState struct {
	etag       string
	sha        string
	verifiedAt time.Time
}

var (
	_ fst.BundleSource       = (*Source)(nil)
	_ fst.FetchAcker         = (*Source)(nil)
	_ fst.VerifiedAtReporter = (*Source)(nil)
)

// Fetch implements fst.BundleSource.
func (src *Source) Fetch(ctx context.Context) (io.ReadCloser, error) {
	src.mu.Lock()
	committed := src.committed
	src.mu.Unlock()

	p, etag, notModified, err := src.Store.getPointer(ctx, committed.etag)
	if err != nil {
		return nil, err
	}
	if notModified {
		src.setPending(committed)
		return nil, fst.ErrNotModified
	}
	next := sourceState{etag: etag, sha: p.Sha256, verifiedAt: p.VerifiedAt}
	if p.Sha256 == committed.sha {
		// Only verified_at moved: same bundle, fresher evidence.
		src.setPending(next)
		return nil, fst.ErrNotModified
	}
	b, err := src.Store.getBundle(ctx, p)
	if err != nil {
		return nil, err
	}
	src.setPending(next)
	return io.NopCloser(bytes.NewReader(b)), nil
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

func apiCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}
