package fastvuln

import (
	"context"

	"github.com/NSXBet/fastvuln/filter"
	"github.com/NSXBet/fastvuln/internal/pkg/build"
	"github.com/NSXBet/fastvuln/internal/pkg/osvhttp"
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
