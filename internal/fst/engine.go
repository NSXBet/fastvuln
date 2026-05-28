package fst

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync/atomic"
	"time"

	"github.com/blevesearch/vellum"
)

// Engine is the lookup surface. Open returns a ready-to-query *Engine; refresh
// runs in a background goroutine until Close. Lookups are safe for
// concurrent use across goroutines.
type Engine struct {
	state           atomic.Pointer[engineState]
	cfg             Config
	bundleSource    BundleSource
	cancel          context.CancelFunc
	refreshDone     chan struct{}
	refreshInterval time.Duration
	logger          *slog.Logger
}

type engineState struct {
	shards map[string]*shardState
}

type shardState struct {
	fst       *vellum.FST
	fstBytes  []byte
	secondary map[string]struct{}
}

// Config is the consumer-facing knobs.
type Config struct {
	Repo            string
	ArtifactName    string
	Token           string
	Shards          []string
	RefreshInterval time.Duration
	Logger          *slog.Logger
}

// BundleSource abstracts where the bundle bytes come from. Production uses
// GitHub Actions artifacts; tests and `act` smoke use a local file source.
type BundleSource interface {
	Fetch(ctx context.Context) (io.ReadCloser, error)
}

// ErrNoBundle is returned by Open when the configured BundleSource cannot
// locate a bundle. Callers decide whether to crash, fall back, or retry.
var ErrNoBundle = errors.New("fst: no bundle available")

// Open builds an Engine from the given BundleSource and starts the refresh
// goroutine. Use OpenFromGitHubArtifact for the production path.
func Open(ctx context.Context, cfg Config, src BundleSource) (*Engine, error) {
	if cfg.RefreshInterval == 0 {
		cfg.RefreshInterval = 5 * time.Minute
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	e := &Engine{
		cfg:             cfg,
		bundleSource:    src,
		refreshInterval: cfg.RefreshInterval,
		logger:          cfg.Logger,
	}
	if err := e.loadOnce(ctx); err != nil {
		return nil, err
	}
	refreshCtx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.refreshDone = make(chan struct{})
	go e.refreshLoop(refreshCtx)
	return e, nil
}

// IsKnownVulnerable returns true iff the exact (shard, pkg, version) triple
// is in the deterministic vuln set. Zero false positives.
func (e *Engine) IsKnownVulnerable(shard, pkg, version string) bool {
	st := e.state.Load()
	if st == nil {
		return false
	}
	s, ok := st.shards[shard]
	if !ok {
		return false
	}
	key := CompositeKey(pkg, version)
	if _, hit := s.secondary[string(key)]; hit {
		return true
	}
	if s.fst == nil {
		return false
	}
	_, found, err := s.fst.Get(key)
	if err != nil {
		e.logger.Warn("fst: vellum get error", "shard", shard, "err", err)
		return false
	}
	return found
}

// Shards returns the shard names currently loaded.
func (e *Engine) Shards() []string {
	st := e.state.Load()
	if st == nil {
		return nil
	}
	out := make([]string, 0, len(st.shards))
	for k := range st.shards {
		out = append(out, k)
	}
	return out
}

// Close stops the refresh goroutine.
func (e *Engine) Close() error {
	if e.cancel != nil {
		e.cancel()
		<-e.refreshDone
	}
	e.state.Store(nil)
	return nil
}

func (e *Engine) loadOnce(ctx context.Context) error {
	rc, err := e.bundleSource.Fetch(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNoBundle, err)
	}
	defer rc.Close()
	manifest, shards, err := UnpackBundle(rc)
	if err != nil {
		return fmt.Errorf("fst: unpack: %w", err)
	}

	wanted := map[string]struct{}{}
	for _, s := range e.cfg.Shards {
		wanted[s] = struct{}{}
	}

	state := &engineState{shards: make(map[string]*shardState, len(shards))}
	for _, name := range manifest.Shards {
		if _, ok := wanted[name]; !ok {
			continue
		}
		s, ok := shards[name]
		if !ok {
			continue
		}
		f, err := vellum.Load(s.fstBytes)
		if err != nil {
			return fmt.Errorf("fst: load shard %q: %w", name, err)
		}
		secondary := map[string]struct{}{}
		if len(s.secondaryJSON) > 0 {
			var entries []secondaryEntry
			if err := json.Unmarshal(s.secondaryJSON, &entries); err != nil {
				return fmt.Errorf("fst: decode secondary %q: %w", name, err)
			}
			for _, p := range entries {
				secondary[string(CompositeKey(p.Package, p.Version))] = struct{}{}
			}
		}
		state.shards[name] = &shardState{
			fst:       f,
			fstBytes:  s.fstBytes,
			secondary: secondary,
		}
	}

	for want := range wanted {
		if _, ok := state.shards[want]; !ok {
			return fmt.Errorf("fst: shard %q missing from bundle (have %v)", want, manifest.Shards)
		}
	}

	e.state.Store(state)
	e.logger.Info("fst: snapshot loaded",
		"shards", len(state.shards),
		"built_at", manifest.BuiltAt.Format(time.RFC3339),
		"cursor", manifest.Cursor.Format(time.RFC3339))
	return nil
}

func (e *Engine) refreshLoop(ctx context.Context) {
	defer close(e.refreshDone)
	ticker := time.NewTicker(e.refreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := e.loadOnce(ctx); err != nil {
				e.logger.Warn("fst: refresh failed", "err", err)
			}
		}
	}
}

// FileBundleSource re-reads a local file each fetch. Used by tests, the
// `act` smoke flow, and offline development.
type FileBundleSource struct {
	Path string
}

// Fetch implements BundleSource.
func (f *FileBundleSource) Fetch(_ context.Context) (io.ReadCloser, error) {
	return os.Open(f.Path)
}

// secondaryEntry is the on-disk shape of a single secondary delta row.
type secondaryEntry struct {
	Package string `json:"pkg"`
	Version string `json:"version"`
}
