package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/oci"
)

// DefaultSyncTimeout bounds the sync in front of a check: below the Bun
// scanner's 30 s limit, with room for the check itself.
const DefaultSyncTimeout = 20 * time.Second

// refreshFlags are check's and scan's --sync: bring the database up to date
// first, when it is due, within a time limit.
type refreshFlags struct {
	on        *bool
	timeout   *time.Duration
	pollAfter *time.Duration
	oci       ociFlags
}

func addRefreshFlags(fs *flag.FlagSet) refreshFlags {
	return refreshFlags{
		on:        fs.Bool("sync", envBool("FASTVULN_SYNC"), "sync first when due: no database, a stale one, or a last poll older than --sync-after (default $FASTVULN_SYNC=1)"),
		timeout:   fs.Duration("sync-timeout", DefaultSyncTimeout, "with --sync: give up the sync after this and answer from the installed database"),
		pollAfter: fs.Duration("sync-after", fastvuln.DefaultPollAfter, "with --sync: poll the stream when the last poll is older than this"),
		oci:       addOCIFlags(fs),
	}
}

// sync refreshes when due, under a shared deadline, and records a refresh span.
// Only an OSV failure is returned: the check answers from the installed data.
func (f refreshFlags) sync(ctx context.Context, l *cmdLog, db *localSources, maxAge time.Duration, stderr io.Writer) (*fastvuln.SyncReport, error) {
	if !*f.on {
		return nil, nil
	}
	rec := events.FromContext(ctx)
	sp := rec.Start(events.SpanRefresh)
	defer rec.End(sp)
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, *f.timeout)
	defer cancel()
	opts := fastvuln.RefreshOptions{PollAfter: *f.pollAfter, MaxAge: maxAge}
	store, err := f.oci.store()
	var res *fastvuln.SyncResult
	if err == nil {
		opts.Store = store
		l.ev.SyncAttempt = true
		res, err = db.Refresh(ctx, opts)
		if res != nil {
			l.ev.Outcome = string(res.Outcome)
		}
		if err != nil {
			l.ev.ErrorCode = errorCode(err)
		}
	}
	interval := *f.pollAfter
	if interval <= 0 {
		interval = fastvuln.DefaultPollAfter
	}
	if st, stateErr := db.feedState(); stateErr == nil {
		if freshness, _ := st.Freshness(time.Now(), maxAge); freshness != localdb.Fresh {
			interval = min(interval, time.Minute)
		}
	}
	if feed := db.syncFeed(ctx, fastvuln.SyncOptions{MinInterval: interval}, stderr); feed != nil {
		l.ev.Sources = []events.SourceSync{feed.SourceSync}
	}
	rep := &fastvuln.SyncReport{DurationMs: time.Since(start).Milliseconds()}
	if err != nil {
		rec.Set(sp, events.Enum(events.AttrOutcome, events.ValueFailed))
		rep.Error = err.Error()
		fmt.Fprintf(stderr, "fastvuln: sync failed, answering from the installed database: %v\n", err)
		return rep, err
	}
	if v, ok := events.ValueOf(string(res.Outcome)); ok {
		rec.Set(sp, events.Enum(events.AttrOutcome, v))
	}
	rep.Outcome = res.Outcome
	return rep, nil
}

// store is the OCI stream --oci names, else the default stream, with
// credentials from the environment. A ghcr.io stream that refuses an
// anonymous pull falls back to a GitHub token.
func (f ociFlags) store() (*stream.Store, error) {
	ref := *f.ref
	if ref == "" {
		ref = fastvuln.DefaultStream
	}
	be, err := oci.Parse(ref)
	if err != nil {
		return nil, err
	}
	be.Username, be.Password = os.Getenv("FASTVULN_OCI_USERNAME"), os.Getenv("FASTVULN_OCI_PASSWORD")
	if be.Registry == "https://ghcr.io" { // a GitHub token goes to GitHub's registry only
		be.Credentials = githubToken
	}
	return oci.New(be), nil
}

// githubToken lists $GH_TOKEN, $GITHUB_TOKEN and the gh CLI's login, in that
// order and without repeats: a set token without read:packages must not hide
// a gh login that has it. GHCR takes any username with a token.
func githubToken(ctx context.Context) []oci.Credential {
	var tokens []string
	for _, k := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		tokens = append(tokens, os.Getenv(k))
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	gh := exec.CommandContext(ctx, ghPath(), "auth", "token", "--hostname", "github.com")
	// Without the two variables: gh would answer with them, not its login.
	gh.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "GH_TOKEN=") || strings.HasPrefix(kv, "GITHUB_TOKEN=")
	})
	if out, err := gh.Output(); err == nil {
		tokens = append(tokens, strings.TrimSpace(string(out)))
	}
	var creds []oci.Credential
	for _, t := range tokens {
		if t != "" && !slices.Contains(creds, oci.Credential{Username: "fastvuln", Password: t}) {
			creds = append(creds, oci.Credential{Username: "fastvuln", Password: t})
		}
	}
	return creds
}

func envBool(name string) bool {
	switch os.Getenv(name) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// ghPath is gh from PATH, else from where Homebrew puts it: a launchd agent
// or systemd timer runs with a PATH that rarely has it.
func ghPath() string {
	if p, err := exec.LookPath("gh"); err == nil {
		return p
	}
	for _, p := range []string{"/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/home/linuxbrew/.linuxbrew/bin/gh"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "gh"
}
