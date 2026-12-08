package fastvuln

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/NSXBet/fastvuln/internal/osvbuild"
	"github.com/NSXBet/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/stream"
	"github.com/NSXBet/fastvuln/stream/oci"
)

// DefaultStream is the public bundle stream Sync reads when
// SyncOptions names none.
const DefaultStream = "ghcr.io/nsxbet/fastvuln-bundle:current"

// DefaultMinInterval is the least time between two Syncs that reach the
// network, when SyncOptions.MinInterval is zero.
const DefaultMinInterval = time.Hour

// OSVOrigin is the State.Origin of a database built by SyncFromOSV.
const OSVOrigin = "osv-dumps"

// SyncOutcome says what a Sync did.
type SyncOutcome string

const (
	SyncSkipped   SyncOutcome = "skipped"   // synced less than MinInterval ago: no network
	SyncUnchanged SyncOutcome = "unchanged" // the stream's pointer did not change
	SyncVerified  SyncOutcome = "verified"  // same bundle, confirmed current more recently
	SyncInstalled SyncOutcome = "installed" // a new bundle was downloaded and installed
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
	// reached the same stream less than this ago; zero means
	// DefaultMinInterval, negative always reaches the network. It is what
	// keeps a Sync on every install from polling the registry.
	MinInterval time.Duration
	// Force ignores MinInterval and downloads the bundle even when it is
	// unchanged.
	Force bool
}

// SyncResult says what a Sync did and what is installed after it.
type SyncResult struct {
	Outcome SyncOutcome
	State   *localdb.State
}

// Sync brings the local database up to date with a bundle stream: one
// conditional read of the stream's pointer, and a download only when it
// names a different bundle. On error the database is left as it was; the
// returned error wraps the cause (stream.ErrNoPointer, an HTTP status, …).
func (db *DB) Sync(ctx context.Context, opts SyncOptions) (*SyncResult, error) {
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
	minInterval := opts.MinInterval
	if minInterval == 0 {
		minInterval = DefaultMinInterval
	}
	now := db.now().UTC()
	origin := st.Backend.String()
	cur, err := db.local.State()
	if err != nil && !errors.Is(err, localdb.ErrMissing) {
		// An unreadable state is replaced by a fresh download.
		cur = nil
	}
	same := cur != nil && cur.Origin == origin
	if same && !opts.Force && now.Sub(cur.CheckedAt) < minInterval {
		return &SyncResult{SyncSkipped, cur}, nil
	}

	version := ""
	if same && !opts.Force {
		version = cur.PointerVersion
	}
	p, newVersion, notModified, err := st.Poll(ctx, version)
	if err != nil {
		return nil, fmt.Errorf("sync %s: %w", origin, err)
	}
	if notModified {
		next, err := db.local.Update(func(s *localdb.State) { s.CheckedAt = now })
		return &SyncResult{SyncUnchanged, next}, err
	}
	if same && !opts.Force && p.Sha256 == cur.BundleSha256 {
		next, err := db.local.Update(func(s *localdb.State) {
			s.PointerVersion = newVersion
			s.VerifiedAt = p.VerifiedAt
			s.CheckedAt = now
		})
		return &SyncResult{SyncVerified, next}, err
	}
	b, err := st.Fetch(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("sync %s: %w", origin, err)
	}
	next := localdb.State{Origin: origin, PointerVersion: newVersion, VerifiedAt: p.VerifiedAt, CheckedAt: now}
	if err := db.local.Install(b, next, p.Sha256); err != nil {
		return nil, err
	}
	installed, err := db.local.State()
	return &SyncResult{SyncInstalled, installed}, err
}

// OSVOptions configures SyncFromOSV.
type OSVOptions struct {
	// Ecosystems to build; empty means npm, PyPI and Go.
	Ecosystems []string
	// BaseURL of the OSV dumps; empty means the public bucket.
	BaseURL string
}

// SyncFromOSV builds the local database straight from the OSV dumps,
// without a bundle stream: a full download of each ecosystem (tens of MB
// for npm) and a build of a few seconds per ecosystem. Its answers are as
// fresh as the dumps were when it started.
func (db *DB) SyncFromOSV(ctx context.Context, opts OSVOptions) (*SyncResult, error) {
	ecosystems := opts.Ecosystems
	if len(ecosystems) == 0 {
		ecosystems = []string{"npm", "PyPI", "Go"}
	}
	started := db.now().UTC()
	bundle, err := osvbuild.Bundle(ctx, opts.BaseURL, ecosystems, db.logger)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(bundle)
	st := localdb.State{Origin: OSVOrigin, VerifiedAt: started, CheckedAt: started}
	if err := db.local.Install(bundle, st, hex.EncodeToString(sum[:])); err != nil {
		return nil, err
	}
	installed, err := db.local.State()
	return &SyncResult{SyncInstalled, installed}, err
}
