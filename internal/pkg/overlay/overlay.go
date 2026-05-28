// Package overlay implements the near-real-time staleness mitigation described
// in IDEA.md §4.6.
//
// For each configured shard, a background goroutine polls the upstream
// modified_id.csv via Source.Delta, fetches the new records via
// Source.FetchRecord, and adds (shard, key) pairs to an in-memory exact set.
//
// Filter consults this set first via Filter.WithOverlay: an overlay hit returns
// (true, nil) immediately, collapsing the operational false-negative window from
// "refresh interval" (hours) to "poll interval" (seconds).
package overlay

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NSXBet/fastvuln/internal/pkg/source"
)

// DeltaSource is the subset of osvhttp.Source the overlay needs. Defined as an
// interface so tests can stub it without spinning an HTTP server.
type DeltaSource interface {
	Delta(ctx context.Context, shard, cursor string) (ids []string, newCursor string, err error)
	FetchRecord(ctx context.Context, shard, id string) ([]source.Entry, error)
}

// Config configures Overlay.
type Config struct {
	// Shards lists which shards to poll. Empty disables the overlay.
	Shards []string

	// DefaultPollInterval is the polling cadence for any shard without an
	// explicit override. Zero falls back to 10s.
	DefaultPollInterval time.Duration

	// PerShardPollInterval overrides DefaultPollInterval for specific shards.
	PerShardPollInterval map[string]time.Duration

	// HistoryWindow caps how long an entry stays in the overlay. Zero falls
	// back to 24h. Entries older than HistoryWindow are evicted on each poll.
	HistoryWindow time.Duration

	// FetchTimeout caps any single Delta or FetchRecord call. Zero falls back
	// to 30s.
	FetchTimeout time.Duration

	// Logger receives structured events. Nil silences.
	Logger *slog.Logger
}

// Overlay maintains an exact set of (shard, key) recently added upstream.
type Overlay struct {
	src    DeltaSource
	cfg    Config
	logger *slog.Logger

	shards map[string]*shardState

	cancel context.CancelFunc
	done   chan struct{}
}

type shardState struct {
	mu              sync.RWMutex
	keys            map[string]time.Time // key → added_at (for TTL eviction)
	cursor          string
	lastPoll        atomic.Int64 // unix nanoseconds; 0 = never
	consecutiveErrs atomic.Int32
	lastErr         atomic.Pointer[string]
}

// ShardStats is the per-shard snapshot exposed for observability.
type ShardStats struct {
	Size            int
	LastPoll        time.Time
	ConsecutiveErrs int32
	LastErr         string
	Cursor          string
}

// New constructs an Overlay. It does not start polling; call Start.
func New(src DeltaSource, cfg Config) *Overlay {
	if cfg.DefaultPollInterval == 0 {
		cfg.DefaultPollInterval = 10 * time.Second
	}
	if cfg.HistoryWindow == 0 {
		cfg.HistoryWindow = 24 * time.Hour
	}
	if cfg.FetchTimeout == 0 {
		cfg.FetchTimeout = 30 * time.Second
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(discard{}, nil))
	}
	o := &Overlay{
		src:    src,
		cfg:    cfg,
		logger: logger,
		shards: make(map[string]*shardState, len(cfg.Shards)),
	}
	for _, sh := range cfg.Shards {
		o.shards[sh] = &shardState{keys: make(map[string]time.Time)}
	}
	return o
}

// Contains reports whether (shard, key) is in the overlay's exact set.
// Zero allocations on the hot path.
func (o *Overlay) Contains(shard, key string) bool {
	s := o.shards[shard]
	if s == nil {
		return false
	}
	s.mu.RLock()
	_, ok := s.keys[key]
	s.mu.RUnlock()
	return ok
}

// AsFilterHook returns Contains as a filter.OverlayFunc-compatible closure.
func (o *Overlay) AsFilterHook() func(shard, key string) bool { return o.Contains }

// Start spawns one goroutine per configured shard. Cancel ctx (or call Close)
// to stop them.
func (o *Overlay) Start(ctx context.Context) {
	loopCtx, cancel := context.WithCancel(ctx)
	o.cancel = cancel
	o.done = make(chan struct{}, len(o.cfg.Shards))

	for _, sh := range o.cfg.Shards {
		go o.pollLoop(loopCtx, sh)
	}
}

// Close stops all polling goroutines. Idempotent.
func (o *Overlay) Close() error {
	if o.cancel == nil {
		return nil
	}
	o.cancel()
	for range o.cfg.Shards {
		<-o.done
	}
	o.cancel = nil
	return nil
}

// Stats returns per-shard observability data.
func (o *Overlay) Stats() map[string]ShardStats {
	out := make(map[string]ShardStats, len(o.shards))
	for name, s := range o.shards {
		s.mu.RLock()
		st := ShardStats{
			Size:            len(s.keys),
			ConsecutiveErrs: s.consecutiveErrs.Load(),
			Cursor:          s.cursor,
		}
		s.mu.RUnlock()
		if ns := s.lastPoll.Load(); ns != 0 {
			st.LastPoll = time.Unix(0, ns)
		}
		if p := s.lastErr.Load(); p != nil {
			st.LastErr = *p
		}
		out[name] = st
	}
	return out
}

// PollOnce runs a single poll cycle for the named shard. Exported for tests.
// In production, the background loop calls this on a ticker.
func (o *Overlay) PollOnce(ctx context.Context, shard string) error {
	s := o.shards[shard]
	if s == nil {
		return errors.New("overlay: unknown shard " + shard)
	}

	ctx, cancel := context.WithTimeout(ctx, o.cfg.FetchTimeout)
	defer cancel()

	s.mu.RLock()
	cursor := s.cursor
	s.mu.RUnlock()

	ids, newCursor, err := o.src.Delta(ctx, shard, cursor)
	if err != nil {
		o.recordErr(s, err)
		return err
	}

	now := time.Now()
	additions := 0
	for _, id := range ids {
		entries, ferr := o.src.FetchRecord(ctx, shard, id)
		if ferr != nil {
			o.logger.Warn("overlay fetch record failed",
				"shard", shard, "id", id, "err", ferr)
			continue
		}
		s.mu.Lock()
		for _, e := range entries {
			if e.Shard != shard {
				continue
			}
			if _, existed := s.keys[e.Key]; !existed {
				additions++
			}
			s.keys[e.Key] = now
		}
		s.mu.Unlock()
	}

	// Evict stale entries.
	cutoff := now.Add(-o.cfg.HistoryWindow)
	evictions := 0
	s.mu.Lock()
	for k, t := range s.keys {
		if t.Before(cutoff) {
			delete(s.keys, k)
			evictions++
		}
	}
	if newCursor != "" {
		s.cursor = newCursor
	}
	size := len(s.keys)
	s.mu.Unlock()

	s.lastPoll.Store(now.UnixNano())
	s.consecutiveErrs.Store(0)
	s.lastErr.Store(nil)

	o.logger.Info("overlay poll",
		"shard", shard,
		"new_ids", len(ids),
		"additions", additions,
		"evictions", evictions,
		"size", size,
		"cursor", newCursor,
	)
	return nil
}

func (o *Overlay) recordErr(s *shardState, err error) {
	s.consecutiveErrs.Add(1)
	msg := err.Error()
	s.lastErr.Store(&msg)
	o.logger.Warn("overlay poll failed",
		"err", err,
		"consecutive", s.consecutiveErrs.Load(),
	)
}

func (o *Overlay) intervalFor(shard string) time.Duration {
	if d, ok := o.cfg.PerShardPollInterval[shard]; ok && d > 0 {
		return d
	}
	return o.cfg.DefaultPollInterval
}

func (o *Overlay) pollLoop(ctx context.Context, shard string) {
	defer func() { o.done <- struct{}{} }()

	// Initial fetch immediately, then on ticker.
	_ = o.PollOnce(ctx, shard)

	t := time.NewTicker(o.intervalFor(shard))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = o.PollOnce(ctx, shard)
		}
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
