// Package manager owns the Filter lifecycle: build, hot-swap, persist, refresh.
package manager

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NSXBet/fastvuln/filter"
	"github.com/NSXBet/fastvuln/internal/pkg/build"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
)

// Config configures Manager.
type Config struct {
	// Sources are the data providers. At least one is required.
	Sources []source.Source

	// Build controls the per-build behavior (shards, FPR, ...).
	Build build.Config

	// RefreshInterval drives the background refresh loop. Zero disables.
	RefreshInterval time.Duration

	// SnapshotPath is the optional warm-start file. Manager reads from it on
	// New (if it exists) and writes to it after each successful Refresh.
	SnapshotPath string

	// Logger receives structured events. Nil = discard.
	Logger *slog.Logger
}

// Manager owns a Filter and refreshes it in the background.
type Manager struct {
	cfg    Config
	logger *slog.Logger

	current atomic.Pointer[filter.Filter]

	loopCtx    context.Context
	loopCancel context.CancelFunc
	loopDone   chan struct{}

	refreshMu sync.Mutex // serializes Refresh calls
}

// New constructs a Manager.
//
// Startup order:
//  1. If SnapshotPath exists and parses, load it (warm start).
//  2. Otherwise, run an initial Refresh.
//  3. Start the background refresh loop if RefreshInterval > 0.
//
// If both the warm-start and the initial refresh fail, New returns an error.
func New(ctx context.Context, cfg Config) (*Manager, error) {
	if len(cfg.Sources) == 0 {
		return nil, errors.New("manager: at least one Source required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	m := &Manager{cfg: cfg, logger: logger}

	if cfg.SnapshotPath != "" {
		if f, err := loadSnapshot(cfg.SnapshotPath); err == nil {
			m.current.Store(f)
			logger.Info("warm start", "path", cfg.SnapshotPath, "shards", f.Shards())
		} else if !errors.Is(err, os.ErrNotExist) {
			logger.Warn("warm start failed", "path", cfg.SnapshotPath, "err", err)
		}
	}

	if m.current.Load() == nil {
		if err := m.Refresh(ctx); err != nil {
			return nil, fmt.Errorf("manager: initial refresh: %w", err)
		}
	}

	if cfg.RefreshInterval > 0 {
		m.loopCtx, m.loopCancel = context.WithCancel(context.Background())
		m.loopDone = make(chan struct{})
		go m.loop()
	}
	return m, nil
}

// Filter returns the currently-loaded Filter. May be nil if construction is
// in progress, but in practice New does not return until a Filter is loaded.
func (m *Manager) Filter() *filter.Filter { return m.current.Load() }

// Refresh builds a new Filter from the configured sources and swaps it in.
// Concurrent Refresh calls are serialized; readers are never blocked.
func (m *Manager) Refresh(ctx context.Context) error {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()

	start := time.Now()
	f, err := build.Run(ctx, m.cfg.Build, m.cfg.Sources...)
	if err != nil {
		m.logger.Error("refresh failed", "err", err, "elapsed", time.Since(start))
		return err
	}
	m.current.Store(f)
	m.logger.Info("refresh ok",
		"shards", f.Shards(),
		"total_bytes", f.Stats().TotalBytes,
		"elapsed", time.Since(start),
	)
	if m.cfg.SnapshotPath != "" {
		if err := persistSnapshot(m.cfg.SnapshotPath, f); err != nil {
			m.logger.Warn("snapshot persist failed", "path", m.cfg.SnapshotPath, "err", err)
		}
	}
	return nil
}

// Close stops the background refresh loop. Idempotent.
func (m *Manager) Close() error {
	if m.loopCancel != nil {
		m.loopCancel()
		<-m.loopDone
	}
	return nil
}

func (m *Manager) loop() {
	defer close(m.loopDone)
	t := time.NewTicker(m.cfg.RefreshInterval)
	defer t.Stop()
	for {
		select {
		case <-m.loopCtx.Done():
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(m.loopCtx, m.cfg.RefreshInterval)
			_ = m.Refresh(ctx)
			cancel()
		}
	}
}

func loadSnapshot(path string) (*filter.Filter, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return filter.ReadFrom(f)
}

func persistSnapshot(path string, f *filter.Filter) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := f.WriteTo(out); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
