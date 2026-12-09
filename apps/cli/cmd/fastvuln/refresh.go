package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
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

// run syncs when due and says what happened, for Report.Sync; nil when
// --sync is off. A failure is reported, not fatal: the check that follows
// answers from the installed database and its freshness decides the exit.
func (f refreshFlags) run(db *fastvuln.DB, maxAge time.Duration, trigger string, stderr io.Writer) *fastvuln.SyncReport {
	if !*f.on {
		return nil
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), *f.timeout)
	defer cancel()
	opts := fastvuln.RefreshOptions{PollAfter: *f.pollAfter, MaxAge: maxAge}
	store, err := f.oci.store()
	var res *fastvuln.SyncResult
	if err == nil {
		opts.Store = store
		res, err = db.Refresh(ctx, opts)
	}
	record(db, syncEvent(trigger, start, res, err), stderr)
	rep := &fastvuln.SyncReport{DurationMs: time.Since(start).Milliseconds()}
	if err != nil {
		rep.Error = err.Error()
		fmt.Fprintf(stderr, "fastvuln: sync failed, answering from the installed database: %v\n", err)
		return rep
	}
	rep.Outcome = res.Outcome
	return rep
}

// store is the OCI stream --oci names, with credentials from the
// environment; nil means the SDK default.
func (f ociFlags) store() (*stream.Store, error) {
	if *f.ref == "" {
		return nil, nil
	}
	be, err := oci.Parse(*f.ref)
	if err != nil {
		return nil, err
	}
	be.Username, be.Password = os.Getenv("FASTVULN_OCI_USERNAME"), os.Getenv("FASTVULN_OCI_PASSWORD")
	return oci.New(be), nil
}

func envBool(name string) bool {
	switch os.Getenv(name) {
	case "1", "true", "yes":
		return true
	}
	return false
}
