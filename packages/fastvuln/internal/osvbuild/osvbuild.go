// Package osvbuild builds a bundle straight from the public OSV dumps: the
// build-full step of the pipeline, and what `fastvuln sync --from osv` and
// fastvuln.DB.SyncFromOSV run on a developer machine.
package osvbuild

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/datasource"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/osvfetch"
)

// ShardError names the shard a build step failed on.
type ShardError struct {
	Shard string
	Err   error
}

func (e *ShardError) Error() string { return e.Shard + ": " + e.Err.Error() }
func (e *ShardError) Unwrap() error { return e.Err }

// Build builds one shard per ecosystem from the OSV dumps at baseURL (empty
// means the public bucket). logger nil means slog.Default().
func Build(ctx context.Context, baseURL string, ecosystems []string, logger *slog.Logger) (*fst.Manifest, []*fst.BuildShardResult, error) {
	if logger == nil {
		logger = slog.Default()
	}
	fetcher := &osvfetch.HTTPFetcher{BaseURL: baseURL}
	rec := events.FromContext(ctx)
	shards := make([]string, 0, len(ecosystems))
	results := make([]*fst.BuildShardResult, 0, len(ecosystems))
	for _, eco := range ecosystems {
		eco = strings.TrimSpace(eco)
		// A shard without a version comparator would load fine and answer
		// "not vulnerable" to every query; refuse to build it.
		if !fst.SupportedShard(eco) {
			return nil, nil, &ShardError{eco, errors.New("no version comparator for this ecosystem")}
		}
		logger.Info("fetching zip", "shard", eco)
		sp := rec.Start(events.SpanBuildDownload)
		zipBytes, err := fetcher.FetchAllZip(ctx, eco)
		files := 1
		if err != nil {
			files = 0
		}
		rec.Set(sp, events.Ecosystem(eco), events.Int(events.AttrBytes, len(zipBytes)), events.Int(events.AttrFiles, files))
		rec.End(sp)
		if err != nil {
			return nil, nil, &ShardError{eco, fmt.Errorf("fetch: %w", err)}
		}
		logger.Info("building shard", "shard", eco, "zip_bytes", len(zipBytes))
		result, err := fst.BuildShardFromZipRecorded(rec, eco, zipBytes)
		if err != nil {
			return nil, nil, &ShardError{eco, fmt.Errorf("build: %w", err)}
		}
		shards = append(shards, eco)
		results = append(results, result)
		logger.Info("shard built", "shard", eco)
	}
	manifest := &fst.Manifest{BuiltAt: time.Now().UTC(), Source: datasource.OSVName, Shards: shards}
	// Resume the modified feed from the newest record actually in each dump,
	// not from "now": anything OSV changed between exporting all.zip and this
	// run finishing is newer than that, so the next delta picks it up instead
	// of skipping it until the next full build.
	for _, r := range results {
		manifest.SetCursor(r.Shard, r.Cursor)
	}
	return manifest, results, nil
}

// Bundle is Build packed into a bundle.
func Bundle(ctx context.Context, baseURL string, ecosystems []string, logger *slog.Logger) ([]byte, error) {
	manifest, results, err := Build(ctx, baseURL, ecosystems, logger)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	rec := events.FromContext(ctx)
	sp := rec.Start(events.SpanBuildPack)
	err = fst.PackBundleFromResults(&buf, manifest, results)
	rec.Set(sp, events.Int(events.AttrBytes, buf.Len()), events.Int(events.AttrEcosystems, len(results)))
	rec.End(sp)
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
