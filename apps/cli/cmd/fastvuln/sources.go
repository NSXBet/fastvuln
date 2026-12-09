package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

const defaultSources = "osv,aikido"

type localSources struct {
	*fastvuln.DB
	feed   *fastvuln.DB
	aikido *fastvuln.Aikido
}

var aikidoConfig = func() fastvuln.Aikido { return fastvuln.Aikido{} }

func openSources(cacheDir, name string) (*localSources, error) {
	if strings.EqualFold(name, fastvuln.AikidoName) {
		return nil, fmt.Errorf("--name %q is reserved for the Aikido feed", name)
	}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: cacheDir, Name: name})
	if err != nil {
		return nil, err
	}
	s := &localSources{DB: db}
	withAikido, err := enabledAikido(os.Getenv("FASTVULN_SOURCES"))
	if err != nil {
		return nil, err
	}
	if withAikido {
		a := aikidoConfig()
		s.aikido = &a
		s.feed, err = fastvuln.Open(fastvuln.Options{CacheDir: filepath.Dir(db.Dir()), Name: fastvuln.AikidoName})
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

func enabledAikido(names string) (bool, error) {
	if names == "" {
		names = defaultSources
	}
	enabled := false
	for _, part := range strings.Split(names, ",") {
		switch n := strings.TrimSpace(part); n {
		case "", fastvuln.DefaultName:
		case fastvuln.AikidoName:
			enabled = true
		default:
			return false, fmt.Errorf("unknown source %q in FASTVULN_SOURCES", n)
		}
	}
	return enabled, nil
}

func (s *localSources) options(opts fastvuln.CheckOptions) fastvuln.CheckOptions {
	opts.RequireOSV, opts.Aikido = true, s.aikido
	return opts
}

func warnSources(w io.Writer, rep *fastvuln.Report) {
	for _, warning := range rep.Warnings {
		sourceNotice(w, "fastvuln: "+warning+"\n")
	}
}

// Optional feed diagnostics must not prevent a CLI verdict on a broken or
// saturated stderr. A caller that supplies its own writer retains ownership.
func sourceNotice(w io.Writer, msg string) {
	f, ok := w.(*os.File)
	if !ok {
		_, _ = io.WriteString(w, msg)
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		writeTimings(f, []byte(msg))
	}()
	timer := time.NewTimer(writeWait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// feedSync keeps the command's diagnostic separate from its metrics fields.
type feedSync struct {
	events.SourceSync
	Error string `json:"error,omitempty"`
}

func (s *localSources) syncFeed(ctx context.Context, opts fastvuln.SyncOptions, stderr io.Writer) *feedSync {
	if s.feed == nil {
		return nil
	}
	res, err := s.feed.SyncAikido(ctx, *s.aikido, opts)
	f := &feedSync{SourceSync: events.SourceSync{Name: fastvuln.AikidoName}}
	if err != nil {
		f.Error = err.Error()
		sourceNotice(stderr, fmt.Sprintf("%s: sync failed: %s\n", f.Name, f.Error))
		// Feed diagnostics can include upstream input. Never store it in events.
		f.Outcome, f.ErrorCode = "failed", errorCode(err)
		recordSyncFailure(s.feed, f.ErrorCode)
	} else {
		f.Outcome, f.Bytes, f.Files, f.Reused = string(res.Outcome), res.Bytes, res.Files, res.Reused
		if res.Outcome != fastvuln.SyncSkipped {
			sourceNotice(stderr, describeSync(res, time.Now())+"\n")
		}
	}
	return f
}

func recordSyncFailure(db *fastvuln.DB, code events.ErrorCode) {
	if code == "" || code == events.ErrBackoff {
		return
	}
	slot := localdb.DB{Dir: db.Dir()}
	_ = slot.WriteSyncFailure(localdb.SyncFailure{At: time.Now().UTC(), Code: string(code)})
}

func (s *localSources) feedState() (*localdb.State, error) {
	if s.feed == nil {
		return nil, localdb.ErrMissing
	}
	return s.feed.State()
}
