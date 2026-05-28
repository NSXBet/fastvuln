package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/internal/pkg/osvhttp"
	"github.com/NSXBet/fastvuln/osvfetch"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: fastvuln-fst <build-full|apply-delta> [flags]\n")
		os.Exit(1)
	}
	switch os.Args[1] {
	case "build-full":
		runBuildFull(os.Args[2:])
	case "apply-delta":
		runApplyDelta(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n", os.Args[1])
		os.Exit(1)
	}
}

func runBuildFull(args []string) {
	fs := flag.NewFlagSet("build-full", flag.ExitOnError)
	ecosystems := fs.String("ecosystems", "npm", "comma-separated ecosystem list")
	out := fs.String("out", "bundle.tar.gz", "output bundle path")
	baseURL := fs.String("base-url", "", "OSV base URL (empty = public)")
	_ = fs.Parse(args)

	ctx := context.Background()
	shards := strings.Split(*ecosystems, ",")

	fetcher := &osvfetch.HTTPFetcher{BaseURL: *baseURL}
	results := make([]*fst.BuildShardResult, 0, len(shards))

	for _, eco := range shards {
		eco = strings.TrimSpace(eco)
		slog.Info("fetching zip", "shard", eco)
		zipBytes, err := fetcher.FetchAllZip(ctx, eco)
		if err != nil {
			slog.Error("fetch zip failed", "shard", eco, "err", err)
			os.Exit(1)
		}
		slog.Info("building shard", "shard", eco, "zip_bytes", len(zipBytes))
		result, err := fst.BuildShardFromZip(eco, zipBytes)
		if err != nil {
			slog.Error("build shard failed", "shard", eco, "err", err)
			os.Exit(1)
		}
		results = append(results, result)
		slog.Info("shard built", "shard", eco)
	}

	manifest := &fst.Manifest{
		BuiltAt: time.Now(),
		Cursor:  time.Now(),
		Shards:  shards,
	}

	f, err := os.Create(*out)
	if err != nil {
		slog.Error("create output failed", "err", err)
		os.Exit(1)
	}
	defer f.Close()

	if err := fst.PackBundleFromResults(f, manifest, results); err != nil {
		slog.Error("pack bundle failed", "err", err)
		os.Exit(1)
	}

	slog.Info("bundle written", "out", *out, "shards", len(results))
	for name, meta := range manifest.ShardMeta {
		slog.Info("shard meta",
			"shard", name,
			"advisories", meta.AdvisoryCount,
			"with_ranges", meta.AdvisoriesWithRanges,
			"coverage_pct", fmt.Sprintf("%.2f", meta.CoveragePct),
			"range_count", meta.RangeCount,
			"pkg_count", meta.PkgCount,
			"fst_size_bytes", meta.FSTSizeBytes,
		)
	}
}

func runApplyDelta(args []string) {
	fs := flag.NewFlagSet("apply-delta", flag.ExitOnError)
	ecosystems := fs.String("ecosystems", "npm", "comma-separated ecosystem list")
	in := fs.String("in", "", "input bundle path (required)")
	out := fs.String("out", "bundle.tar.gz", "output bundle path")
	threshold := fs.Int("compaction-threshold", fst.DefaultCompactionThreshold, "dirty pkg compaction threshold")
	baseURL := fs.String("base-url", "", "OSV base URL (empty = public)")
	_ = fs.Parse(args)

	if *in == "" {
		fmt.Fprintf(os.Stderr, "apply-delta: --in is required\n")
		os.Exit(1)
	}

	ctx := context.Background()
	shards := strings.Split(*ecosystems, ",")

	inf, err := os.Open(*in)
	if err != nil {
		slog.Error("open input bundle failed", "err", err)
		os.Exit(1)
	}
	defer inf.Close()

	manifest, results, err := fst.UnpackBundleForUpdate(inf)
	if err != nil {
		slog.Error("unpack bundle failed", "err", err)
		os.Exit(1)
	}

	cursor := manifest.Cursor.Format(time.RFC3339)
	fetcher := &osvfetch.HTTPFetcher{BaseURL: *baseURL}
	source := &osvhttp.Source{BaseURL: *baseURL}

	// Build a lookup map from shard name → result index.
	byName := make(map[string]int, len(results))
	for i, r := range results {
		byName[r.Shard] = i
	}

	newCursor := cursor
	for _, eco := range shards {
		eco = strings.TrimSpace(eco)
		slog.Info("fetching delta", "shard", eco, "cursor", cursor)
		ids, newestCursor, err := source.Delta(ctx, eco, cursor)
		if err != nil {
			slog.Error("delta fetch failed", "shard", eco, "err", err)
			os.Exit(1)
		}
		if newestCursor != "" && newestCursor > newCursor {
			newCursor = newestCursor
		}
		if len(ids) == 0 {
			slog.Info("no delta", "shard", eco)
			continue
		}
		slog.Info("delta ids", "shard", eco, "count", len(ids))

		var modified []fst.ExtractedRange
		for _, id := range ids {
			body, err := fetcher.FetchRecord(ctx, eco, id)
			if err != nil {
				slog.Warn("fetch record failed", "shard", eco, "id", id, "err", err)
				continue
			}
			var rec fst.OSVRecord
			if err := json.Unmarshal(body, &rec); err != nil {
				slog.Warn("parse record failed", "shard", eco, "id", id, "err", err)
				continue
			}
			modified = append(modified, fst.ExtractRangesFromRecord(eco, &rec)...)
		}

		idx, ok := byName[eco]
		if !ok {
			slog.Error("shard not found in bundle", "shard", eco)
			os.Exit(1)
		}
		updated, err := fst.ApplyDeltaToResult(results[idx], modified, *threshold)
		if err != nil {
			slog.Error("apply delta failed", "shard", eco, "err", err)
			os.Exit(1)
		}
		results[idx] = updated
		slog.Info("delta applied", "shard", eco, "modified_ranges", len(modified))
	}

	// Parse and update cursor.
	if newCursor != cursor {
		t, err := time.Parse(time.RFC3339, newCursor)
		if err == nil {
			manifest.Cursor = t
		}
	}

	outf, err := os.Create(*out)
	if err != nil {
		slog.Error("create output failed", "err", err)
		os.Exit(1)
	}
	defer outf.Close()

	if err := fst.PackBundleFromResults(outf, manifest, results); err != nil {
		slog.Error("pack bundle failed", "err", err)
		os.Exit(1)
	}

	slog.Info("bundle written", "out", *out)
}
