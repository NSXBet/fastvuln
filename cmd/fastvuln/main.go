package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/internal/pkg/osvhttp"
	"github.com/NSXBet/fastvuln/osvfetch"
)

// runSummary is the JSON shape written by --summary; the same data feeds the
// human-readable markdown written by --markdown. Workflows read it to decide
// whether to upload the new bundle and to render the GH Actions step summary.
type runSummary struct {
	Operation    string         `json:"operation"`
	StartedAt    time.Time      `json:"started_at"`
	FinishedAt   time.Time      `json:"finished_at"`
	CursorBefore string         `json:"cursor_before,omitempty"`
	CursorAfter  string         `json:"cursor_after,omitempty"`
	AnyChanges   bool           `json:"any_changes"`
	Shards       []shardSummary `json:"shards"`
	BundlePath   string         `json:"bundle_path,omitempty"`
}

type shardSummary struct {
	Name             string `json:"name"`
	DeltaAdvisoryIDs int    `json:"delta_advisory_ids"`
	ModifiedRanges   int    `json:"modified_ranges"`
	AdvisoriesAfter  int    `json:"advisories_after,omitempty"`
	RangesAfter      int    `json:"ranges_after,omitempty"`
	PkgsAfter        int    `json:"pkgs_after,omitempty"`
	Status           string `json:"status"` // "applied" | "noop" | "rebuilt" | "error"
	Error            string `json:"error,omitempty"`
}

func writeSummary(s *runSummary, jsonPath, mdPath string) {
	if jsonPath != "" {
		body, _ := json.MarshalIndent(s, "", "  ")
		if err := os.WriteFile(jsonPath, body, 0o644); err != nil {
			slog.Warn("write summary json failed", "err", err)
		}
	}
	if mdPath != "" {
		if err := os.WriteFile(mdPath, renderSummaryMarkdown(s), 0o644); err != nil {
			slog.Warn("write summary md failed", "err", err)
		}
	}
}

func renderSummaryMarkdown(s *runSummary) []byte {
	var b strings.Builder
	title := "fastvuln — " + s.Operation
	fmt.Fprintf(&b, "## %s\n\n", title)

	switch {
	case !s.AnyChanges && s.Operation == "apply-delta":
		fmt.Fprintf(&b, "**Result:** no changes. Bundle was not regenerated.\n\n")
	case s.AnyChanges:
		fmt.Fprintf(&b, "**Result:** changes applied, bundle regenerated.\n\n")
	default:
		fmt.Fprintf(&b, "**Result:** bundle rebuilt.\n\n")
	}

	if s.CursorBefore != "" || s.CursorAfter != "" {
		if s.CursorBefore == s.CursorAfter && s.CursorBefore != "" {
			fmt.Fprintf(&b, "**Cursor:** `%s` (unchanged)\n\n", s.CursorBefore)
		} else {
			fmt.Fprintf(&b, "**Cursor:** `%s` → `%s`\n\n",
				orDash(s.CursorBefore), orDash(s.CursorAfter))
		}
	}

	fmt.Fprintln(&b, "| Shard | Status | Δ Advisories | Δ Ranges | Total advisories | Total ranges | Total pkgs |")
	fmt.Fprintln(&b, "|---|---|---:|---:|---:|---:|---:|")
	shards := append([]shardSummary(nil), s.Shards...)
	sort.Slice(shards, func(i, j int) bool { return shards[i].Name < shards[j].Name })
	for _, sh := range shards {
		icon := statusIcon(sh.Status)
		fmt.Fprintf(&b, "| `%s` | %s %s | %d | %d | %s | %s | %s |\n",
			sh.Name, icon, sh.Status,
			sh.DeltaAdvisoryIDs, sh.ModifiedRanges,
			intOrDash(sh.AdvisoriesAfter), intOrDash(sh.RangesAfter), intOrDash(sh.PkgsAfter))
	}

	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "_Run took %s · finished at %s._\n",
		s.FinishedAt.Sub(s.StartedAt).Round(time.Millisecond),
		s.FinishedAt.UTC().Format(time.RFC3339))
	return []byte(b.String())
}

func statusIcon(status string) string {
	switch status {
	case "applied", "rebuilt":
		return "✅"
	case "noop":
		return "⚪"
	case "error":
		return "❌"
	default:
		return "•"
	}
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func intOrDash(n int) string {
	if n == 0 {
		return "—"
	}
	return fmt.Sprintf("%d", n)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: fastvuln <sync|check|scan|build-full|apply-delta|drift|publish|fetch|verified> [flags]\n")
		os.Exit(1)
	}
	switch os.Args[1] {
	case "build-full":
		runBuildFull(os.Args[2:])
	case "apply-delta":
		runApplyDelta(os.Args[2:])
	case "publish":
		runPublish(os.Args[2:])
	case "fetch":
		runFetch(os.Args[2:])
	case "verified":
		runVerified(os.Args[2:])
	case "drift":
		runDrift(os.Args[2:])
	case "sync":
		runSync(os.Args[2:])
	case "check":
		runCheck(os.Args[2:])
	case "scan":
		runScan(os.Args[2:])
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
	summaryJSON := fs.String("summary", "", "write a JSON run summary here")
	summaryMD := fs.String("markdown", "", "write a markdown run summary here")
	_ = fs.Parse(args)

	ctx := context.Background()
	shards := strings.Split(*ecosystems, ",")

	summary := &runSummary{Operation: "build-full", StartedAt: time.Now()}
	defer func() {
		summary.FinishedAt = time.Now()
		writeSummary(summary, *summaryJSON, *summaryMD)
	}()

	manifest, results, err := buildFromOSV(ctx, *baseURL, shards)
	if err != nil {
		var se *shardError
		if errors.As(err, &se) {
			summary.Shards = append(summary.Shards, shardSummary{Name: se.shard, Status: "error", Error: se.err.Error()})
		}
		slog.Error("build failed", "err", err)
		os.Exit(1)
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

	summary.AnyChanges = true
	summary.BundlePath = *out
	summary.CursorAfter = manifest.Cursor.Format(time.RFC3339Nano)
	slog.Info("bundle written", "out", *out, "shards", len(results))
	for name, meta := range manifest.ShardMeta {
		summary.Shards = append(summary.Shards, shardSummary{
			Name:            name,
			Status:          "rebuilt",
			AdvisoriesAfter: meta.AdvisoryCount,
			RangesAfter:     meta.RangeCount,
			PkgsAfter:       meta.PkgCount,
		})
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

// shardError names the shard a build step failed on.
type shardError struct {
	shard string
	err   error
}

func (e *shardError) Error() string { return e.shard + ": " + e.err.Error() }
func (e *shardError) Unwrap() error { return e.err }

// buildFromOSV builds one shard per ecosystem from the public OSV dumps.
func buildFromOSV(ctx context.Context, baseURL string, ecosystems []string) (*fst.Manifest, []*fst.BuildShardResult, error) {
	fetcher := &osvfetch.HTTPFetcher{BaseURL: baseURL}
	shards := make([]string, 0, len(ecosystems))
	results := make([]*fst.BuildShardResult, 0, len(ecosystems))
	for _, eco := range ecosystems {
		eco = strings.TrimSpace(eco)
		// A shard without a version comparator would load fine and answer
		// "not vulnerable" to every query; refuse to build it.
		if !fst.SupportedShard(eco) {
			return nil, nil, &shardError{eco, errors.New("no version comparator for this ecosystem")}
		}
		slog.Info("fetching zip", "shard", eco)
		zipBytes, err := fetcher.FetchAllZip(ctx, eco)
		if err != nil {
			return nil, nil, &shardError{eco, fmt.Errorf("fetch: %w", err)}
		}
		slog.Info("building shard", "shard", eco, "zip_bytes", len(zipBytes))
		result, err := fst.BuildShardFromZip(eco, zipBytes)
		if err != nil {
			return nil, nil, &shardError{eco, fmt.Errorf("build: %w", err)}
		}
		shards = append(shards, eco)
		results = append(results, result)
		slog.Info("shard built", "shard", eco)
	}
	manifest := &fst.Manifest{BuiltAt: time.Now(), Source: "osv", Shards: shards}
	// Resume the modified feed from the newest record actually in each dump,
	// not from "now": anything OSV changed between exporting all.zip and this
	// run finishing is newer than that, so the next delta picks it up instead
	// of skipping it until the next full build.
	for _, r := range results {
		manifest.SetCursor(r.Shard, r.Cursor)
	}
	return manifest, results, nil
}

func runApplyDelta(args []string) {
	fs := flag.NewFlagSet("apply-delta", flag.ExitOnError)
	ecosystems := fs.String("ecosystems", "", "comma-separated ecosystem list; empty = every shard in the bundle (any other value must still name them all)")
	in := fs.String("in", "", "input bundle path (required)")
	out := fs.String("out", "bundle.tar.gz", "output bundle path")
	threshold := fs.Int("compaction-threshold", fst.DefaultCompactionThreshold, "dirty pkg compaction threshold")
	maxShrink := fs.Float64("max-shrink", 0.02, "refuse a delta that removes more than this fraction of a shard's ranges or packages (1 = no limit)")
	baseURL := fs.String("base-url", "", "OSV base URL (empty = public)")
	summaryJSON := fs.String("summary", "", "write a JSON run summary here")
	summaryMD := fs.String("markdown", "", "write a markdown run summary here")
	_ = fs.Parse(args)

	if *in == "" {
		fmt.Fprintf(os.Stderr, "apply-delta: --in is required\n")
		os.Exit(1)
	}

	ctx := context.Background()
	summary := &runSummary{Operation: "apply-delta", StartedAt: time.Now()}
	defer func() {
		summary.FinishedAt = time.Now()
		writeSummary(summary, *summaryJSON, *summaryMD)
	}()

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

	// Every shard in the bundle gets its delta. A shard skipped here keeps its
	// old cursor and ranges while the bundle is republished as current — it
	// silently stops seeing new advisories — so a list that leaves one out is
	// refused rather than honoured.
	shards := manifest.Shards
	if *ecosystems != "" {
		listed := map[string]bool{}
		for _, eco := range strings.Split(*ecosystems, ",") {
			listed[strings.TrimSpace(eco)] = true
		}
		for _, sh := range manifest.Shards {
			if !listed[sh] {
				slog.Error("--ecosystems leaves a bundle shard without updates", "shard", sh, "bundle_shards", manifest.Shards)
				os.Exit(1)
			}
		}
	}

	summary.CursorBefore = manifest.Cursor.Format(time.RFC3339Nano)
	fetcher := &osvfetch.HTTPFetcher{BaseURL: *baseURL}
	source := &osvhttp.Source{BaseURL: *baseURL}

	// Build a lookup map from shard name → result index.
	byName := make(map[string]int, len(results))
	for i, r := range results {
		byName[r.Shard] = i
	}

	// Any failure below exits before the bundle is written, so the cursor in
	// the published bundle never moves past an advisory that wasn't applied.
	// Skipping one and advancing anyway would lose it until the next full.
	for _, eco := range shards {
		eco = strings.TrimSpace(eco)
		idx, ok := byName[eco]
		if !ok {
			slog.Error("shard not found in bundle", "shard", eco)
			os.Exit(1)
		}
		cursor, ok := manifest.Cursors[eco]
		if !ok {
			slog.Error("bundle has no cursor for shard", "shard", eco)
			os.Exit(1)
		}
		slog.Info("fetching delta", "shard", eco, "cursor", cursor)
		ids, newest, err := source.Delta(ctx, eco, cursor)
		if err != nil {
			summary.Shards = append(summary.Shards, shardSummary{Name: eco, Status: "error", Error: err.Error()})
			slog.Error("delta fetch failed", "shard", eco, "err", err)
			os.Exit(1)
		}
		if len(ids) == 0 {
			slog.Info("no delta", "shard", eco)
			summary.Shards = append(summary.Shards, shardSummary{Name: eco, Status: "noop"})
			continue
		}
		slog.Info("delta ids", "shard", eco, "count", len(ids))

		var modified []fst.ExtractedRange
		for _, id := range ids {
			body, err := fetcher.FetchRecord(ctx, eco, id)
			if err != nil {
				slog.Error("fetch record failed", "shard", eco, "id", id, "err", err)
				os.Exit(1)
			}
			var rec fst.OSVRecord
			if err := json.Unmarshal(body, &rec); err != nil {
				slog.Error("parse record failed", "shard", eco, "id", id, "err", err)
				os.Exit(1)
			}
			modified = append(modified, fst.ExtractRangesFromRecord(eco, &rec)...)
		}

		updated, err := fst.ApplyDeltaToResult(results[idx], ids, modified, *threshold)
		if err != nil {
			summary.Shards = append(summary.Shards, shardSummary{Name: eco, Status: "error", Error: err.Error()})
			slog.Error("apply delta failed", "shard", eco, "err", err)
			os.Exit(1)
		}
		if err := checkShrink(results[idx], updated, *maxShrink); err != nil {
			summary.Shards = append(summary.Shards, shardSummary{Name: eco, Status: "error", Error: err.Error()})
			slog.Error("delta refused", "shard", eco, "err", err)
			os.Exit(1)
		}
		results[idx] = updated
		manifest.SetCursor(eco, newest)
		summary.Shards = append(summary.Shards, shardSummary{
			Name:             eco,
			DeltaAdvisoryIDs: len(ids),
			ModifiedRanges:   len(modified),
			Status:           "applied",
		})
		summary.AnyChanges = true
		slog.Info("delta applied", "shard", eco, "modified_ranges", len(modified))
	}
	summary.CursorAfter = manifest.Cursor.Format(time.RFC3339Nano)

	// If nothing changed, skip the output bundle entirely. The workflow uses
	// this absence as the signal to skip the artifact upload.
	if !summary.AnyChanges {
		slog.Info("no changes — skipping bundle write", "in", *in, "out", *out)
		return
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

	// After repack, populate "after" totals from the freshly computed shard
	// meta so the markdown table shows the post-state.
	for i, sh := range summary.Shards {
		if meta, ok := manifest.ShardMeta[sh.Name]; ok {
			summary.Shards[i].AdvisoriesAfter = meta.AdvisoryCount
			summary.Shards[i].RangesAfter = meta.RangeCount
			summary.Shards[i].PkgsAfter = meta.PkgCount
		}
	}
	summary.BundlePath = *out
	slog.Info("bundle written", "out", *out)
}

// checkShrink refuses a delta that removes more than maxShrink of a shard's
// ranges or packages. Advisories are withdrawn one at a time; a delta that
// erases a large slice of the index is far more likely an upstream accident
// (records served empty, a mass bad edit) or a bug in this worker than real
// news, and publishing it would silently un-learn every advisory it dropped.
// The run fails loudly instead; a human can re-run with a higher limit or
// rebuild with build-full.
func checkShrink(before, after *fst.BuildShardResult, maxShrink float64) error {
	if maxShrink >= 1 {
		return nil
	}
	count := func(r *fst.BuildShardResult) (ranges, pkgs int, err error) {
		rs, err := fst.EffectiveRanges(r)
		if err != nil {
			return 0, 0, err
		}
		seen := map[string]struct{}{}
		for _, x := range rs {
			seen[x.Pkg] = struct{}{}
		}
		return len(rs), len(seen), nil
	}
	r0, p0, err := count(before)
	if err != nil {
		return err
	}
	r1, p1, err := count(after)
	if err != nil {
		return err
	}
	for _, c := range []struct {
		what          string
		before, after int
	}{{"ranges", r0, r1}, {"packages", p0, p1}} {
		if c.before > 0 && float64(c.before-c.after) > maxShrink*float64(c.before) {
			return fmt.Errorf("delta would shrink %s from %d to %d (more than %.1f%%)", c.what, c.before, c.after, 100*maxShrink)
		}
	}
	return nil
}
