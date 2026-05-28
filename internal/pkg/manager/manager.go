// Package manager owns the Filter lifecycle: build, hot-swap, persist, refresh.
package manager

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NSXBet/fastvuln/filter"
	"github.com/NSXBet/fastvuln/internal/pkg/build"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
	"github.com/NSXBet/fastvuln/store"
)

// Config configures Manager.
type Config struct {
	// Sources are the data providers. At least one is required.
	Sources []source.Source

	// Build controls the per-build behavior (shards, FPR, ...).
	Build build.Config

	// RefreshInterval drives the background refresh loop. Zero disables.
	RefreshInterval time.Duration

	// SnapshotPath is a convenience for the common case "persist to one local
	// file". If set and SnapshotStore is nil, Manager wraps the path in a
	// store.LocalFile. Ignored when SnapshotStore is non-nil.
	SnapshotPath string

	// SnapshotStore plugs in any persistence backend that satisfies
	// store.Store (Postgres, S3, Redis, HTTP, etc). Takes precedence over
	// SnapshotPath. See package store for the contract and the LocalFile /
	// Memory implementations.
	SnapshotStore store.Store

	// Logger receives structured events. Nil = discard.
	Logger *slog.Logger

	// Overlay, when non-nil, is consulted via Filter.WithOverlay so recent
	// upstream additions short-circuit the bloom and close the operational
	// false-negative window. Construct via overlay.New + Start; Manager will
	// take ownership of Close.
	Overlay OverlayHook
}

// OverlayHook is the minimal contract Manager needs from an overlay: a
// (shard, key) predicate that returns true when the key is in the recent-
// additions set. internal/pkg/overlay.Overlay satisfies this via its
// Contains method.
type OverlayHook interface {
	Contains(shard, key string) bool
}

// Manager owns a Filter and refreshes it in the background.
type Manager struct {
	logger *slog.Logger

	cfgMu sync.RWMutex
	cfg   Config

	current atomic.Pointer[filter.Filter]

	revision atomic.Uint64

	loopCtx    context.Context
	loopCancel context.CancelFunc
	loopDone   chan struct{}

	refreshMu sync.Mutex // serializes Refresh calls
}

// Revision is the number of successful Refreshes since New (including the
// initial one). E2E and operators use it to confirm reloads landed.
func (m *Manager) Revision() uint64 { return m.revision.Load() }

// SwapConfig atomically replaces the manager's Config and triggers an
// immediate Refresh. Returns the refresh error (the swap is rolled back on
// failure so the old config keeps serving).
func (m *Manager) SwapConfig(ctx context.Context, next Config) error {
	if len(next.Sources) == 0 {
		return errors.New("manager: SwapConfig requires at least one Source")
	}
	m.cfgMu.Lock()
	prev := m.cfg
	m.cfg = next
	m.cfgMu.Unlock()

	if err := m.Refresh(ctx); err != nil {
		m.cfgMu.Lock()
		m.cfg = prev
		m.cfgMu.Unlock()
		return err
	}
	return nil
}

func (m *Manager) config() Config {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()
	return m.cfg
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
	// Backward compat: bare SnapshotPath wraps in a LocalFile store.
	if cfg.SnapshotStore == nil && cfg.SnapshotPath != "" {
		cfg.SnapshotStore = store.LocalFile{Path: cfg.SnapshotPath}
	}

	m := &Manager{logger: logger}
	m.cfg = cfg

	if cfg.SnapshotStore != nil {
		if f, err := cfg.SnapshotStore.Load(ctx); err == nil {
			if cfg.Overlay != nil {
				f = f.WithOverlay(cfg.Overlay.Contains)
			}
			m.current.Store(f)
			m.revision.Add(1)
			logger.Info("warm start", "shards", f.Shards(), "built_at", f.Stats().BuiltAt)
		} else if !errors.Is(err, store.ErrNoSnapshot) {
			logger.Warn("warm start failed", "err", err)
		}
	}

	if m.current.Load() == nil {
		if err := m.Refresh(ctx); err != nil {
			// Fail-closed: install a sentinel Filter so callers stay on the slow
			// path instead of crashing. Service stays up; observability surfaces
			// the fact that we have no real data.
			if shards := cfg.Build.Shards; len(shards) > 0 {
				m.current.Store(filter.AlwaysContain(shards...))
				logger.Warn("initial refresh failed; serving fail-closed sentinel", "err", err, "shards", shards)
			} else {
				return nil, fmt.Errorf("manager: initial refresh: %w", err)
			}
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

	cfg := m.config()
	start := time.Now()
	f, err := build.Run(ctx, cfg.Build, cfg.Sources...)
	if err != nil {
		m.logger.Error("refresh failed", "err", err, "elapsed", time.Since(start))
		return err
	}
	for _, name := range f.Shards() {
		st := f.Stats().Shards[name]
		bitsPerEntry := 0.0
		if st.EntryCount > 0 {
			bitsPerEntry = float64(st.BitSize) / float64(st.EntryCount)
		}
		m.logger.Info("bloom built",
			"shard", name,
			"entries", st.EntryCount,
			"bits", st.BitSize,
			"hash_funcs", st.HashFunctions,
			"bytes", st.Bytes,
			"bits_per_entry", fmt.Sprintf("%.2f", bitsPerEntry),
			"fpr", st.EstimatedFPRate,
		)
	}
	if cfg.Overlay != nil {
		f = f.WithOverlay(cfg.Overlay.Contains)
	}
	m.current.Store(f)
	m.revision.Add(1)
	m.logger.Info("refresh ok",
		"revision", m.revision.Load(),
		"shards", f.Shards(),
		"total_bytes", f.Stats().TotalBytes,
		"elapsed", time.Since(start),
	)
	if cfg.SnapshotStore != nil {
		if err := cfg.SnapshotStore.Save(ctx, f); err != nil {
			m.logger.Warn("snapshot persist failed", "err", err)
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
			cfg := m.config()
			ctx, cancel := context.WithTimeout(m.loopCtx, cfg.RefreshInterval)
			_ = m.Refresh(ctx)
			cancel()
		}
	}
}

