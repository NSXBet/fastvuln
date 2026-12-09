package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

func syncCommand(args []string, stdout, stderr io.Writer) (code int) {
	l := startCommand(events.KindSync, "", stderr)
	defer l.finish(&code)
	sp := l.rec.Start(events.SpanFlags)
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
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
	code, ok := parseFlags(fs, args)
	l.rec.End(sp)
	l.ev.Trigger = *trigger
	if !ok {
		if code != fastvuln.ExitClean {
			return l.usage()
		}
		return code
	}

	sources, err := syncSources(*from)
	if err != nil {
		fmt.Fprintf(stderr, "sync: %v\n", err)
		return l.usage()
	}
	db, err := dbf.locate(l.rec)
	if err != nil {
		fmt.Fprintf(stderr, "sync: %v\n", err)
		l.ev.ErrorCode = errorCode(err)
		return 1
	}
	ctx := events.WithRecorder(context.Background(), l.rec)

	if *verify {
		if state, err := db.State(); err == nil && state.Source != "" && state.Source != fastvuln.DefaultName {
			fmt.Fprintln(stderr, "verify: primary database does not hold OSV")
			l.ev.ErrorCode = events.ErrOther
			return 1
		}
		if err := db.Verify(); err != nil {
			fmt.Fprintf(stderr, "verify: %v\n", err)
			l.ev.ErrorCode = errorCode(err)
			return 1
		}
		fmt.Fprintf(stderr, "%s: every file matches its manifest\n", db.Dir())
		if db.feed != nil {
			if err := db.feed.VerifyAikido(*db.aikido); err != nil {
				sourceNotice(stderr, fmt.Sprintf("aikido: %v\n", err))
			} else {
				sourceNotice(stderr, "aikido: every file matches its manifest\n")
			}
		}
		return 0
	}

	var res *fastvuln.SyncResult
	if len(sources) > 0 { // only osv today
		l.ev.SyncAttempt = true
		res, err = db.SyncFromOSV(ctx, fastvuln.OSVOptions{Ecosystems: strings.Split(*ecosystems, ","), BaseURL: *baseURL, ReplaceSource: *replaceSource})
	} else {
		opts := fastvuln.SyncOptions{MinInterval: *minInterval, Force: *force, Revalidate: *revalidate, ReplaceSource: *replaceSource}
		if opts.Store, err = of.store(); err != nil {
			l.ev.ErrorCode = errorCode(err)
			fmt.Fprintf(stderr, "sync: %v\n", err)
			return 1
		}
		l.ev.SyncAttempt = true
		res, err = db.Sync(ctx, opts)
	}
	l.ev = syncEvent(*trigger, l.t0, res, err)
	recordSyncFailure(db.DB, l.ev.ErrorCode)
	feedCtx, cancel := context.WithTimeout(ctx, DefaultSyncTimeout)
	defer cancel()
	var feeds []feedSync
	if feed := db.syncFeed(feedCtx, fastvuln.SyncOptions{MinInterval: *minInterval, Force: *force, Revalidate: *revalidate, ReplaceSource: *replaceSource}, stderr); feed != nil {
		l.ev.Sources = []events.SourceSync{feed.SourceSync}
		feeds = []feedSync{*feed}
		if feed.Outcome == string(fastvuln.SyncSkipped) {
			sourceNotice(stderr, "aikido: up to date (checked recently)\n")
		}
	}
	if err != nil {
		if st, stErr := db.State(); stErr == nil {
			_, age := st.Freshness(time.Now(), 0)
			fmt.Fprintf(stderr, "sync: %v (kept the local database, verified %s ago)\n", err, age.Round(time.Minute))
		} else {
			fmt.Fprintf(stderr, "sync: %v\n", err)
		}
		return 1
	}
	fmt.Fprintln(stderr, describeSync(res, time.Now()))
	if *jsonOut {
		// The state, with what this sync did.
		b, _ := json.MarshalIndent(struct {
			Outcome fastvuln.SyncOutcome `json:"outcome"`
			*localdb.State
			Downloaded *syncDownload `json:"downloaded,omitempty"`
			Sources    []feedSync    `json:"sources,omitempty"`
		}{res.Outcome, res.State, downloadOf(res), feeds}, "", "  ")
		fmt.Fprintln(stdout, string(b))
	}
	return 0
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

// knownSources are the values --from takes. It selects how to build the
// primary database, independently of the enabled optional feeds.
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
