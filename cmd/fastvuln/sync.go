package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/internal/bundlestore"
	"github.com/NSXBet/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/internal/localdb"
)

// defaultStream is the public bundle stream a consumer syncs from when no
// stream is configured.
const defaultStream = "ghcr.io/nsxbet/fastvuln-bundle:current"

// fromOSVOrigin is the Origin of a database built locally from the OSV dumps.
const fromOSVOrigin = "osv-dumps"

// syncOutcome says what a sync did.
type syncOutcome string

const (
	syncSkipped   syncOutcome = "skipped"   // checked recently; no network
	syncUnchanged syncOutcome = "unchanged" // pointer unchanged
	syncVerified  syncOutcome = "verified"  // same bundle, newer verified_at
	syncInstalled syncOutcome = "installed" // new bundle downloaded
)

type syncOptions struct {
	// MinInterval skips the network when the last sync reached the origin
	// less than this ago. It is what keeps every `bun install` from
	// polling the registry.
	MinInterval time.Duration
	// Force downloads the bundle even if the pointer is unchanged.
	Force bool
	Now   func() time.Time
}

// syncStream brings db up to date with the stream st. A failure leaves the
// local database as it was.
func syncStream(ctx context.Context, db *localdb.DB, st *bundlestore.Store, opts syncOptions) (syncOutcome, *localdb.State, error) {
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	origin := st.Backend.String()
	cur, err := db.State()
	if err != nil && !errors.Is(err, localdb.ErrMissing) {
		// An unreadable state is replaced by a fresh download.
		cur = nil
	}
	same := cur != nil && cur.Origin == origin
	if same && !opts.Force && now.Sub(cur.CheckedAt) < opts.MinInterval {
		return syncSkipped, cur, nil
	}

	version := ""
	if same && !opts.Force {
		version = cur.PointerVersion
	}
	p, newVersion, notModified, err := st.Poll(ctx, version)
	if err != nil {
		return "", cur, err
	}
	if notModified {
		next, err := db.Update(func(s *localdb.State) { s.CheckedAt = now })
		return syncUnchanged, next, err
	}
	if same && !opts.Force && p.Sha256 == cur.BundleSha256 {
		next, err := db.Update(func(s *localdb.State) {
			s.PointerVersion = newVersion
			s.VerifiedAt = p.VerifiedAt
			s.CheckedAt = now
		})
		return syncVerified, next, err
	}
	b, err := st.Fetch(ctx, p)
	if err != nil {
		return "", cur, err
	}
	next := localdb.State{Origin: origin, PointerVersion: newVersion, VerifiedAt: p.VerifiedAt, CheckedAt: now}
	if err := db.Install(b, next, p.Sha256); err != nil {
		return "", cur, err
	}
	st2, err := db.State()
	return syncInstalled, st2, err
}

// installFromOSV builds a database from the public OSV dumps. Its answers are
// as fresh as the dumps were when this run started.
func installFromOSV(ctx context.Context, db *localdb.DB, baseURL string, ecosystems []string) (*localdb.State, error) {
	started := time.Now().UTC()
	manifest, results, err := buildFromOSV(ctx, baseURL, ecosystems)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, manifest, results); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(buf.Bytes())
	st := localdb.State{Origin: fromOSVOrigin, VerifiedAt: started, CheckedAt: started}
	if err := db.Install(buf.Bytes(), st, hex.EncodeToString(sum[:])); err != nil {
		return nil, err
	}
	return db.State()
}

func runSync(args []string) {
	fs := flag.NewFlagSet("sync", flag.ExitOnError)
	cacheDir := fs.String("cache-dir", "", "local database root (default $FASTVULN_CACHE_DIR, else the user cache dir + /fastvuln)")
	name := fs.String("name", "osv", "local database name")
	minInterval := fs.Duration("min-interval", time.Hour, "do not contact the origin if the last sync did less than this ago")
	force := fs.Bool("force", false, "ignore --min-interval and download the bundle even if unchanged")
	fromOSV := fs.Bool("from-osv", false, "build the database from the public OSV dumps instead of a bundle stream")
	ecosystems := fs.String("ecosystems", "npm,PyPI,Go", "with --from-osv: ecosystems to build")
	baseURL := fs.String("base-url", "", "with --from-osv: OSV base URL (empty = public)")
	verify := fs.Bool("verify", false, "check every file of the local database against its manifest, then exit")
	jsonOut := fs.Bool("json", false, "print the database state as JSON on stdout")
	sf := addStoreFlags(fs)
	_ = fs.Parse(args)

	root := *cacheDir
	if root == "" {
		var err error
		if root, err = localdb.DefaultRoot(); err != nil {
			fail("%v", err)
		}
	}
	db, err := localdb.Open(root, *name)
	if err != nil {
		fail("%v", err)
	}
	ctx := context.Background()

	if *verify {
		if err := db.Verify(); err != nil {
			fail("verify: %v", err)
		}
		fmt.Fprintf(os.Stderr, "%s: every file matches its manifest\n", db.Dir)
		return
	}

	var (
		outcome syncOutcome
		st      *localdb.State
	)
	if *fromOSV {
		st, err = installFromOSV(ctx, db, *baseURL, strings.Split(*ecosystems, ","))
		outcome = syncInstalled
	} else {
		if *sf.oci == "" && *sf.bucket == "" {
			*sf.oci = defaultStream
		}
		outcome, st, err = syncStream(ctx, db, sf.store(ctx), syncOptions{MinInterval: *minInterval, Force: *force})
	}
	if err != nil {
		if st != nil {
			_, age := st.Freshness(time.Now(), 0)
			fail("sync: %v (kept the local database, verified %s ago)", err, age.Round(time.Minute))
		}
		fail("sync: %v", err)
	}
	fmt.Fprintln(os.Stderr, describeSync(outcome, st, time.Now()))
	if *jsonOut {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
	}
}

func describeSync(outcome syncOutcome, st *localdb.State, now time.Time) string {
	short := st.BundleSha256
	if len(short) > 12 {
		short = short[:12]
	}
	_, age := st.Freshness(now, 0)
	what := map[syncOutcome]string{
		syncSkipped:   "up to date (checked recently)",
		syncUnchanged: "up to date",
		syncVerified:  "up to date (publisher confirmed it)",
		syncInstalled: "installed",
	}[outcome]
	return fmt.Sprintf("%s: %s, bundle %s from %s, shards %s, verified %s ago",
		st.Source, what, short, st.Origin, strings.Join(st.Shards, ","), age.Round(time.Minute))
}
