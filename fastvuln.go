package fastvuln

import (
	"context"

	"github.com/NSXBet/fastvuln/filter"
	"github.com/NSXBet/fastvuln/internal/pkg/build"
	"github.com/NSXBet/fastvuln/internal/pkg/manager"
	"github.com/NSXBet/fastvuln/internal/pkg/osvhttp"
	"github.com/NSXBet/fastvuln/internal/pkg/overlay"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
	"github.com/NSXBet/fastvuln/internal/pkg/static"
)

// Filter is the read-side of a snapshot. See filter.Filter.
type Filter = filter.Filter

// Source is the contract for data providers. See internal/pkg/source.
type Source = source.Source

// Entry is one (shard, key) pair emitted by a Source.
type Entry = source.Entry

// BuildConfig configures Build.
type BuildConfig = build.Config

// Build runs the given sources for the selected shards and materializes a Filter.
func Build(ctx context.Context, cfg BuildConfig, sources ...Source) (*Filter, error) {
	return build.Run(ctx, cfg, sources...)
}

// StaticSource reads OSV JSON from <root>/<ecosystem>/*.json. Each subdirectory
// is one shard. Useful for tests, CI fixtures, and air-gapped builds.
type StaticSource = static.Source

// OSVHTTPSource fetches per-ecosystem all.zip from a GCS-hosted OSV bucket
// (defaults to https://storage.googleapis.com/osv-vulnerabilities).
type OSVHTTPSource = osvhttp.Source

// Config configures a Manager.
type Config = manager.Config

// Manager owns a Filter and refreshes it in the background. Use Filter() on
// the hot path; the returned pointer is safe to hold across calls.
type Manager = manager.Manager

// New constructs a Manager. See manager.New for semantics.
func New(ctx context.Context, cfg Config) (*Manager, error) {
	return manager.New(ctx, cfg)
}

// Overlay is the near-real-time staleness mitigation (IDEA.md §4.6). Polls
// per-shard modified_id.csv on a tight cadence and maintains an exact set of
// recently-added (shard, key) pairs that Filter consults before the bloom.
type Overlay = overlay.Overlay

// OverlayConfig configures an Overlay.
type OverlayConfig = overlay.Config

// NewOverlay constructs an Overlay backed by src. Call Start to begin polling.
// An *OSVHTTPSource satisfies the required interface.
func NewOverlay(src *OSVHTTPSource, cfg OverlayConfig) *Overlay {
	return overlay.New(src, cfg)
}
