package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

func runSync(args []string) {
	fs := flag.NewFlagSet("sync", flag.ExitOnError)
	dbf := addDBFlags(fs)
	minInterval := fs.Duration("min-interval", fastvuln.DefaultMinInterval, "do not contact the origin if the last sync did less than this ago")
	revalidate := fs.Bool("revalidate", false, "always fetch the pointer and manifest and verify reused files without allowing rollback")
	force := fs.Bool("force", false, "ignore --min-interval and download the bundle even if unchanged")
	replaceSource := fs.Bool("replace-source", false, "allow replacing a database of a different or unknown source")
	from := fs.String("from", "", "build the database on this machine from these sources instead of downloading a bundle (comma-separated; known: osv)")
	ecosystems := fs.String("ecosystems", "npm,PyPI,Go", "with --from: ecosystems to build")
	baseURL := fs.String("base-url", "", "with --from osv: OSV base URL (empty = public)")
	verify := fs.Bool("verify", false, "check local database state, the manifest and all files, then exit")
	jsonOut := fs.Bool("json", false, "print the database state as JSON on stdout")
	trigger := addTriggerFlag(fs)
	of := addOCIFlags(fs)
	_ = fs.Parse(args)

	sources, err := syncSources(*from)
	if err != nil {
		recordFailure(events.KindSync, *trigger, *dbf.cacheDir, errUsage, os.Stderr)
		fmt.Fprintf(os.Stderr, "sync: %v\n", err)
		os.Exit(2)
	}
	db, err := dbf.open()
	if err != nil {
		recordFailure(events.KindSync, *trigger, *dbf.cacheDir, err, os.Stderr)
		fail("%v", err)
	}
	ctx := context.Background()

	if *verify {
		if err := db.Verify(); err != nil {
			fail("verify: %v", err)
		}
		fmt.Fprintf(os.Stderr, "%s: every file matches its manifest\n", db.Dir())
		return
	}

	var res *fastvuln.SyncResult
	start := time.Now()
	if len(sources) > 0 { // only osv today
		res, err = db.SyncFromOSV(ctx, fastvuln.OSVOptions{Ecosystems: strings.Split(*ecosystems, ","), BaseURL: *baseURL, ReplaceSource: *replaceSource})
	} else {
		opts := fastvuln.SyncOptions{MinInterval: *minInterval, Force: *force, Revalidate: *revalidate, ReplaceSource: *replaceSource}
		if opts.Store, err = of.store(); err != nil {
			record(db, syncEvent(*trigger, start, nil, err), os.Stderr)
			fail("%v", err)
		}
		res, err = db.Sync(ctx, opts)
	}
	ev := syncEvent(*trigger, start, res, err)
	if err != nil {
		record(db, ev, os.Stderr)
		if st, stErr := db.State(); stErr == nil {
			_, age := st.Freshness(time.Now(), 0)
			fail("sync: %v (kept the local database, verified %s ago)", err, age.Round(time.Minute))
		}
		fail("sync: %v", err)
	}
	fmt.Fprintln(os.Stderr, describeSync(res, time.Now()))
	if *jsonOut {
		// The state, with what this sync did.
		b, _ := json.MarshalIndent(struct {
			Outcome fastvuln.SyncOutcome `json:"outcome"`
			*localdb.State
			Downloaded *syncDownload `json:"downloaded,omitempty"`
		}{res.Outcome, res.State, downloadOf(res)}, "", "  ")
		fmt.Println(string(b))
	}
	record(db, ev, os.Stderr) // after the answer
}

// syncDownload is what an installing sync moved, in `sync --json`.
type syncDownload struct {
	Bytes  int64 `json:"bytes"`  // compressed bytes downloaded
	Files  int   `json:"files"`  // files downloaded
	Reused int   `json:"reused"` // files kept from the database it replaced
}

func downloadOf(res *fastvuln.SyncResult) *syncDownload {
	if res.Outcome != fastvuln.SyncInstalled {
		return nil
	}
	return &syncDownload{Bytes: res.Bytes, Files: res.Files, Reused: res.Reused}
}

func describeSync(res *fastvuln.SyncResult, now time.Time) string {
	st := res.State
	short := st.BundleSha256
	if len(short) > 12 {
		short = short[:12]
	}
	_, age := st.Freshness(now, 0)
	what := map[fastvuln.SyncOutcome]string{
		fastvuln.SyncSkipped:   "up to date (checked recently)",
		fastvuln.SyncUnchanged: "up to date",
		fastvuln.SyncVerified:  "up to date (publisher confirmed it)",
		fastvuln.SyncInstalled: "installed",
	}[res.Outcome]
	if res.Outcome == fastvuln.SyncInstalled && res.Files > 0 {
		// A sync from a stream: say how much of the bundle it had to fetch.
		what = fmt.Sprintf("installed (downloaded %d files, %s; kept %d unchanged)", res.Files, byteSize(res.Bytes), res.Reused)
	}
	return fmt.Sprintf("%s: %s, bundle %s from %s, shards %s, verified %s ago",
		st.Source, what, short, st.Origin, strings.Join(st.Shards, ","), age.Round(time.Minute))
}

// knownSources are the values --from takes. The flag is a list so that a
// second source can join OSV without a new flag.
var knownSources = []string{"osv"}

// syncSources parses --from: the sources to build the database from, none
// for the default (a bundle stream).
func syncSources(from string) ([]string, error) {
	names := strings.Split(from, ",")
	sources := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || slices.Contains(sources, name) {
			continue
		}
		if !slices.Contains(knownSources, name) {
			return nil, fmt.Errorf("unknown source %q in --from (known: %s)", name, strings.Join(knownSources, ", "))
		}
		sources = append(sources, name)
	}
	return sources, nil
}
