// Package reloader watches a YAML config file and hot-reloads a Manager when
// it changes. Triggers: fsnotify write events on the file, and SIGHUP.
package reloader

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/NSXBet/fastvuln/internal/pkg/config"
	"github.com/NSXBet/fastvuln/internal/pkg/manager"
	"github.com/fsnotify/fsnotify"
)

// Reloader watches a YAML config file and applies updates to a Manager.
type Reloader struct {
	mgr    *manager.Manager
	path   string
	logger *slog.Logger

	successes atomic.Uint64
	failures  atomic.Uint64

	stopFn context.CancelFunc
	done   chan struct{}
}

// New constructs a Reloader. The file at path must already parse and apply
// successfully via Reload(ctx); use this as your initial wiring.
func New(mgr *manager.Manager, path string, logger *slog.Logger) *Reloader {
	if logger == nil {
		logger = slog.Default()
	}
	return &Reloader{mgr: mgr, path: filepath.Clean(path), logger: logger}
}

// Successes returns the number of successful reloads applied so far.
func (r *Reloader) Successes() uint64 { return r.successes.Load() }

// Failures returns the number of reload attempts that failed validation or refresh.
func (r *Reloader) Failures() uint64 { return r.failures.Load() }

// Reload parses the file, builds a manager.Config, and atomically swaps it
// into the Manager (which triggers a Refresh). Used both for one-shot reloads
// and from the background watcher.
func (r *Reloader) Reload(ctx context.Context) error {
	f, err := config.Load(r.path)
	if err != nil {
		r.failures.Add(1)
		r.logger.Warn("reload: parse failed", "path", r.path, "err", err)
		return err
	}
	cfg, err := f.ToManagerConfig()
	if err != nil {
		r.failures.Add(1)
		r.logger.Warn("reload: translate failed", "path", r.path, "err", err)
		return err
	}
	if err := r.mgr.SwapConfig(ctx, cfg); err != nil {
		r.failures.Add(1)
		r.logger.Warn("reload: refresh failed", "err", err)
		return err
	}
	r.successes.Add(1)
	r.logger.Info("reload ok", "revision", r.mgr.Revision(), "successes", r.successes.Load())
	return nil
}

// Start begins watching the file (fsnotify) and listening for SIGHUP. Returns
// after the watcher is attached. Stop with Close.
func (r *Reloader) Start(ctx context.Context) error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	// Watch the parent directory and filter by file name. fsnotify on macOS/Linux
	// observes renames properly when the directory is watched.
	if err := w.Add(filepath.Dir(r.path)); err != nil {
		w.Close()
		return err
	}

	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)

	loopCtx, cancel := context.WithCancel(ctx)
	r.stopFn = cancel
	r.done = make(chan struct{})

	go func() {
		defer close(r.done)
		defer w.Close()
		defer signal.Stop(hupCh)

		var debounce *time.Timer
		trigger := func(reason string) {
			r.logger.Info("reload triggered", "reason", reason)
			rctx, rcancel := context.WithTimeout(loopCtx, 30*time.Second)
			defer rcancel()
			_ = r.Reload(rctx)
		}
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-hupCh:
				trigger("SIGHUP")
			case ev, ok := <-w.Events:
				if !ok {
					return
				}
				if filepath.Clean(ev.Name) != r.path {
					continue
				}
				if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
					continue
				}
				// Debounce: editors often write+rename, producing multiple events.
				if debounce != nil {
					debounce.Stop()
				}
				debounce = time.AfterFunc(100*time.Millisecond, func() { trigger("fsnotify:" + ev.Op.String()) })
			case err, ok := <-w.Errors:
				if !ok {
					return
				}
				r.logger.Warn("watcher error", "err", err)
			}
		}
	}()
	return nil
}

// Close stops the watcher.
func (r *Reloader) Close() error {
	if r.stopFn == nil {
		return errors.New("reloader: not started")
	}
	r.stopFn()
	<-r.done
	return nil
}
