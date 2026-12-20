package fastvuln

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/osvbuild"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/oci"
)

// DefaultStream is the public bundle stream Sync reads when
// SyncOptions names none.
const DefaultStream = "ghcr.io/nsxbet/fastvuln-bundle:current"

// DefaultMinInterval is the throttling interval used by the CLI.
const DefaultMinInterval = time.Hour

// DefaultPollAfter is how old the last poll of the stream may be before
// Refresh polls again, when RefreshOptions.PollAfter is zero.
const DefaultPollAfter = 10 * time.Minute

// staleDebounce is the least time between two Refresh polls while the
// database is stale: often enough to pick up a publisher that recovers,
// rarely enough that a burst of installs makes one request.
const staleDebounce = time.Minute

// SyncFailureBackoff is the least time between a Sync that failed to reach
// the stream and the next one that tries again (or MinInterval, if shorter).
const SyncFailureBackoff = 5 * time.Minute

// ErrRollback means the stream names a bundle built before the one
// installed from it, or one that moves a shard's cursor back or drops a
// shard (an older delta of the same build): a registry serving an old
// pointer, by fault or by an attacker replaying it. The local database is
// kept; Force installs it.
var ErrRollback = errors.New("stream names an older bundle than the installed one")

// ErrSyncBackoff means the last Sync of this database failed less than
// SyncFailureBackoff ago, so this one did not reach the network. The local
// database is untouched; Force retries at once.
var ErrSyncBackoff = errors.New("last sync failed recently; not retrying yet")

// OSVOrigin is the State.Origin of a database built by SyncFromOSV.
const OSVOrigin = "osv-dumps"

// SyncOutcome says what a Sync did.
type SyncOutcome string

const (
	SyncSkipped   SyncOutcome = "skipped"   // synced less than MinInterval ago: no network
	SyncUnchanged SyncOutcome = "unchanged" // the stream's pointer did not change
	SyncVerified  SyncOutcome = "verified"  // same bundle, confirmed current more recently
	SyncInstalled SyncOutcome = "installed" // a new bundle was installed: its files that changed were downloaded
)

// SyncOptions configures Sync.
type SyncOptions struct {
	// Stream is an OCI reference to sync from, such as
	// "ghcr.io/owner/fastvuln-bundle:current", read anonymously; empty means
	// DefaultStream. Ignored when Store is set.
	Stream string
	// Store is the stream to sync from, for any backend or credentials
	// (stream/oci with a token, stream/s3). It overrides Stream.
	Store *stream.Store
	// MinInterval skips the network when the last Sync of this database
	// reached the same stream less than this ago. Zero or negative always
	// reaches the network. It is what
	// keeps a Sync on every install from polling the registry.
	MinInterval time.Duration
	// Force ignores MinInterval and downloads the whole bundle, even when it
	// is unchanged and even the files the local database already holds.
	Force bool
	// Revalidate always fetches the pointer and manifest, even for the same
	// bundle. It checks for rollbacks and verifies any reused files against
	// the origin manifest, so cached state cannot vouch for cached data.
	Revalidate bool
	// ReplaceSource permits overwriting a database of another or unknown source.
	ReplaceSource bool
}

// SyncResult says what a Sync did and what is installed after it.
type SyncResult struct {
	Outcome SyncOutcome
	State   *localdb.State
	// Bytes is what the sync downloaded of the bundle: the stored
	// (compressed) size of the files it fetched, zero when it fetched none.
	// After SyncFromOSV it is the size of the bundle built.
	Bytes int64
	// Files and Reused split the files of an installed bundle: Files were
	// downloaded, Reused were taken from the database it replaced because
	// they had not changed. After a delta tick only the manifest and each
	// changed shard's delta layer are downloaded.
	Files, Reused int
}

// Sync brings the local database up to date with a bundle stream: one
// conditional read of the stream's pointer, and a download only when it
// names a different bundle, and then only of the files the local database
// does not hold yet. On error the database is left as it was, except
// that its state records the failure (State.FailedAt, State.LastError) so
// the next Sync backs off (ErrSyncBackoff); the returned error wraps the
// cause (stream.ErrNoPointer, an oci.StatusError, …).
func (db *DB) Sync(ctx context.Context, opts SyncOptions) (result *SyncResult, syncErr error) {
	rec := events.FromContext(ctx)
	source := rec.Start(events.SpanSyncSource)
	defer func() { endSyncSource(rec, source, events.ValueOSV, result, syncErr) }()
	st := opts.Store
	if st == nil {
		ref := opts.Stream
		if ref == "" {
			ref = DefaultStream
		}
		be, err := oci.Parse(ref)
		if err != nil {
			return nil, err
		}
		st = oci.New(be)
	}
	// One sync at a time per database: a second one (an install while the
	// background timer syncs) waits, then reads the state the first left
	// and normally skips the network.
	unlock, err := db.local.Lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	defer func() { db.finishSync(result, syncErr) }()
	now := db.now().UTC()
	origin := st.Backend.String()
	cur, stateErr := db.local.State()
	if err := checkSyncState(cur, stateErr, DefaultName, opts.ReplaceSource); err != nil {
		return nil, err
	}
	same := cur != nil && cur.Origin == origin && checkSyncSource(cur, DefaultName, false) == nil
	// A database this build cannot read (one in an older bundle format) is
	// never up to date: no throttle, no conditional read, no "verified".
	// A failure still backs off, so a stream that cannot be read yet is not
	// asked again on every call.
	usable := same && db.local.Readable() == nil
	if same && !opts.Force && !opts.Revalidate && opts.MinInterval > 0 {
		if elapsed := now.Sub(cur.CheckedAt); usable && elapsed >= 0 && elapsed < opts.MinInterval {
			return &SyncResult{Outcome: SyncSkipped, State: cur}, nil
		}
		if elapsed := now.Sub(cur.FailedAt); !cur.FailedAt.IsZero() &&
			elapsed >= 0 && elapsed < min(opts.MinInterval, SyncFailureBackoff) {
			return nil, fmt.Errorf("%w (%s ago: %s)", ErrSyncBackoff, elapsed.Round(time.Second), cur.LastError)
		}
	}
	// A failure is recorded on the live database of this origin, so the next
	// Sync backs off; a caller canceling is not the origin failing. With no
	// database of this origin there is nowhere to record it, and every Sync
	// tries again.
	failed := func(err error) error {
		err = fmt.Errorf("sync %s: %w", origin, err)
		if same && ctx.Err() == nil {
			_, _ = db.local.Update(func(s *localdb.State) {
				s.FailedAt = db.now().UTC()
				s.LastError = err.Error()
			})
		}
		return err
	}

	version := ""
	if usable && !opts.Force && !opts.Revalidate {
		version = cur.PointerVersion
	}
	query := rec.Start(events.SpanSyncQuery)
	p, newVersion, notModified, err := st.Poll(ctx, version)
	rec.End(query)
	if err != nil {
		return nil, failed(err)
	}
	if notModified {
		next, err := db.local.Update(func(s *localdb.State) {
			s.CheckedAt = now
			s.FailedAt, s.LastError = time.Time{}, ""
		})
		return &SyncResult{Outcome: SyncUnchanged, State: next}, err
	}
	if usable && !opts.Force && !opts.Revalidate && p.Sha256 == cur.BundleSha256 {
		next, err := db.local.Update(func(s *localdb.State) {
			s.PointerVersion = newVersion
			if p.VerifiedAt.After(s.VerifiedAt) { // an older pointer never moves the stamp back
				s.VerifiedAt = p.VerifiedAt
			}
			s.CheckedAt = now
			s.FailedAt, s.LastError = time.Time{}, ""
		})
		return &SyncResult{Outcome: SyncVerified, State: next}, err
	}
	if same && !opts.Force && p.BuiltAt.Before(cur.BuiltAt) {
		return nil, failed(fmt.Errorf("%w (stream %s, installed %s)", ErrRollback,
			p.BuiltAt.Format(time.RFC3339), cur.BuiltAt.Format(time.RFC3339)))
	}
	// The pointer is checked before anything is downloaded, the manifest
	// against the pointer, and every file against the manifest.
	r, err := st.Reader(p)
	if err != nil {
		return nil, failed(err)
	}
	manifest, m, err := readSyncManifest(ctx, rec, r)
	if err != nil {
		return nil, failed(err)
	}
	// An empty source is a legacy OSV bundle. ReplaceSource applies to the
	// database already on disk, not to the source this stream may install.
	if m.Source != "" && m.Source != DefaultName {
		return nil, failed(fmt.Errorf("stream bundle holds source %q, not OSV", m.Source))
	}
	if same && !opts.Force {
		if err := db.refuseOlderCursors(m); err != nil {
			return nil, failed(err)
		}
	}
	next := localdb.State{Origin: origin, PointerVersion: newVersion, VerifiedAt: p.VerifiedAt, CheckedAt: now}
	rep, err := db.local.InstallFilesContext(ctx, localdb.Files{
		Manifest: manifest,
		Fetch:    func(path string, w io.Writer) error { return r.File(ctx, path, w) },
		NoReuse:  opts.Force,
	}, next)
	if err != nil {
		// A bundle this build cannot install (or a full disk) would be
		// downloaded again on every Sync: back off as for a download error.
		return nil, failed(err)
	}
	installed, err := db.local.State()
	return &SyncResult{Outcome: SyncInstalled, State: installed, Bytes: r.Bytes(), Files: r.Blobs(), Reused: rep.Reused}, err
}

func readSyncManifest(ctx context.Context, rec *events.Recorder, r *stream.Reader) ([]byte, *fst.Manifest, error) {
	sp := rec.Start(events.SpanSyncManifest)
	defer rec.End(sp)
	b, err := r.Manifest(ctx)
	rec.Set(sp, events.Int64(events.AttrBytes, r.Bytes()), events.Int(events.AttrFiles, r.Blobs()))
	if err != nil {
		return nil, nil, err
	}
	m, err := fst.ParseManifest(b)
	return b, m, err
}

func endSyncSource(rec *events.Recorder, sp events.Ref, source events.Value, res *SyncResult, err error) {
	outcome := events.ValueFailed
	if err == nil && res != nil {
		outcome = events.Value(res.Outcome)
	}
	rec.Set(sp, events.Enum(events.AttrSource, source), events.Enum(events.AttrOutcome, outcome))
	rec.End(sp)
}

// refuseOlderCursors is the rollback guard built_at cannot be: a delta tick
// does not advance built_at, so an older delta of the same full build would
// pass it. Each shard's cursor (the newest OSV modified time the shard
// reflects) only moves forward on a stream, since a publish refuses to move
// it back unless forced. A bundle that moves one back, or drops a shard,
// knows less than the installed database. Like the built_at guard it applies
// only to the origin the database came from, and Force skips it.
func (db *DB) refuseOlderCursors(m *fst.Manifest) error {
	installed, err := db.local.Cursors()
	if err != nil {
		// A live database whose manifest cannot be read must stay
		// replaceable; the built_at guard above still applied.
		return nil
	}
	for _, shard := range slices.Sorted(maps.Keys(installed)) {
		have := installed[shard]
		got, ok := m.Cursors[shard]
		if !ok {
			return fmt.Errorf("%w: shard %s is installed and missing from the stream's bundle", ErrRollback, shard)
		}
		if got.Before(have) {
			return fmt.Errorf("%w: shard %s cursor %s, installed %s", ErrRollback, shard,
				got.Format(time.RFC3339Nano), have.Format(time.RFC3339Nano))
		}
	}
	return nil
}

// RefreshOptions configures Refresh.
type RefreshOptions struct {
	// Stream and Store select the stream as in SyncOptions.
	Stream string
	Store  *stream.Store
	// PollAfter: a database whose last poll is older than this is polled
	// (one conditional request); zero means DefaultPollAfter.
	PollAfter time.Duration
	// MaxAge: a database the publisher confirmed longer ago than this is
	// polled after a minute even if polled recently; zero means
	// DefaultMaxAge. Use the MaxAge of the Check that follows.
	MaxAge time.Duration
}

// Refresh syncs only when it is due, for the path in front of an install:
// a missing database always, a stale one at most once a minute, a fresh one
// when its last poll is older than PollAfter. Otherwise it returns at once
// (SyncSkipped) without touching the network. Bound it with ctx: on error
// the installed database is unchanged, and the Check that follows reports
// its freshness.
func (db *DB) Refresh(ctx context.Context, opts RefreshOptions) (*SyncResult, error) {
	pollAfter := opts.PollAfter
	if pollAfter <= 0 {
		pollAfter = DefaultPollAfter
	}
	maxAge := opts.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}
	interval := pollAfter
	st, err := db.local.State()
	switch {
	case err != nil:
		interval = -1 // missing or unreadable: always ask
	default:
		if f, _ := st.Freshness(db.now(), maxAge); f != localdb.Fresh {
			interval = min(interval, staleDebounce)
		}
	}
	return db.Sync(ctx, SyncOptions{Stream: opts.Stream, Store: opts.Store, MinInterval: interval})
}

// OSVOptions configures SyncFromOSV.
type OSVOptions struct {
	// Ecosystems to build; empty means npm, PyPI, Go and Packagist.
	Ecosystems []string
	// BaseURL of the OSV dumps; empty means the public bucket.
	BaseURL string
	// ReplaceSource permits overwriting a database of another or unknown source.
	ReplaceSource bool
}

// SyncFromOSV builds the local database straight from the OSV dumps,
// without a bundle stream: a full download of each ecosystem (tens of MB
// for npm) and a build of a few seconds per ecosystem. Its answers are as
// fresh as the dumps were when it started.
func (db *DB) SyncFromOSV(ctx context.Context, opts OSVOptions) (result *SyncResult, syncErr error) {
	rec := events.FromContext(ctx)
	source := rec.Start(events.SpanSyncSource)
	defer func() { endSyncSource(rec, source, events.ValueOSV, result, syncErr) }()
	ecosystems := opts.Ecosystems
	if len(ecosystems) == 0 {
		ecosystems = []string{"npm", "PyPI", "Go", "Packagist"}
	}
	started := db.now().UTC()
	build := rec.Start(events.SpanSyncBuild)
	bundle, buildErr := osvbuild.Bundle(ctx, opts.BaseURL, ecosystems, db.logger)
	rec.End(build)
	if buildErr != nil && ctx.Err() != nil {
		return nil, buildErr
	}
	// The install takes the lock Sync holds: its cleanup removes temporary
	// directories older than ten minutes, which without the lock could be
	// the one a long stream Sync is still writing. The build above stays
	// outside it, so a stream Sync is not held up for the build's length.
	unlock, err := db.local.Lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	defer func() { db.finishSync(result, syncErr) }()
	if buildErr != nil {
		return nil, buildErr
	}
	cur, stateErr := db.local.State()
	if err := checkSyncState(cur, stateErr, DefaultName, opts.ReplaceSource); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(bundle)
	st := localdb.State{Origin: OSVOrigin, VerifiedAt: started, CheckedAt: started}
	if err := db.local.InstallContext(ctx, bundle, st, hex.EncodeToString(sum[:])); err != nil {
		return nil, err
	}
	installed, err := db.local.State()
	return &SyncResult{Outcome: SyncInstalled, State: installed, Bytes: int64(len(bundle))}, err
}
