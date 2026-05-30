// Command fastvuln-bloom is the bloom-filter worker CLI: it builds and
// incrementally updates a name-only probabilistic snapshot from OSV data.
//
// It is the sibling of cmd/fastvuln-fst. The two pipelines run side by side as
// independent options:
//
//   - fastvuln-fst    → deterministic, range-aware (name, version) → vulnerable?
//   - fastvuln-bloom  → probabilistic, name-only    name → ever in an advisory?
//
// Subcommands and flags mirror fastvuln-fst so the GitHub workflows stay
// symmetric (build-full weekly + apply-delta every 10 minutes, skip-on-noop).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln"
	"github.com/NSXBet/fastvuln/filter"
	"github.com/NSXBet/fastvuln/internal/pkg/osvhttp"
)

// runSummary is the JSON shape written by --summary; the same data feeds the
// human-readable markdown written by --markdown. Mirrors the fastvuln-fst
// summary so the two pipelines render comparable GH Actions step summaries.
type runSummary struct {
	Operation  string         `json:"operation"`
	StartedAt  time.Time      `json:"started_at"`
	FinishedAt time.Time      `json:"finished_at"`
	AnyChanges bool           `json:"any_changes"`
	Shards     []shardSummary `json:"shards"`
	TotalBytes uint64         `json:"total_bytes,omitempty"`
	SnapPath   string         `json:"snapshot_path,omitempty"`
}

type shardSummary struct {
	Name         string  `json:"name"`
	Status       string  `json:"status"` // "applied" | "noop" | "rebuilt" | "error"
	DeltaIDs     int     `json:"delta_ids,omitempty"`
	NewKeys      int     `json:"new_keys,omitempty"`
	Names        uint64  `json:"names,omitempty"`
	Bytes        uint64  `json:"bytes,omitempty"`
	FPR          float64 `json:"fpr,omitempty"`
	CursorBefore string  `json:"cursor_before,omitempty"`
	CursorAfter  string  `json:"cursor_after,omitempty"`
	Error        string  `json:"error,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: fastvuln-bloom <build-full|apply-delta> [flags]\n")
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
	out := fs.String("out", "snapshot.bin", "output snapshot path")
	fpr := fs.Float64("fpr", 0.001, "target false positive rate")
	baseURL := fs.String("base-url", "", "OSV base URL (empty = public)")
	summaryJSON := fs.String("summary", "", "write a JSON run summary here")
	summaryMD := fs.String("markdown", "", "write a markdown run summary here")
	_ = fs.Parse(args)

	ctx := context.Background()
	shards := splitCSV(*ecosystems)

	summary := &runSummary{Operation: "build-full", StartedAt: time.Now()}
	defer func() {
		summary.FinishedAt = time.Now()
		writeSummary(summary, *summaryJSON, *summaryMD)
	}()

	src := &osvhttp.Source{BaseURL: *baseURL, Ecosystems: shards}

	slog.Info("building bloom", "shards", shards, "fpr", *fpr)
	f, err := fastvuln.Build(ctx, fastvuln.BuildConfig{Shards: shards, FalsePositiveRate: *fpr}, src)
	if err != nil {
		summary.Shards = append(summary.Shards, shardSummary{Name: strings.Join(shards, ","), Status: "error", Error: err.Error()})
		slog.Error("build failed", "err", err)
		os.Exit(1)
	}

	// Seed each shard's cursor with the newest modified_id.csv timestamp so the
	// delta job knows where to resume. We only need the cursor, not the ids.
	for _, sh := range shards {
		if _, newest, derr := src.Delta(ctx, sh, ""); derr == nil && newest != "" {
			f.SetProvenanceCursor(sh, newest)
		} else if derr != nil {
			slog.Warn("cursor seed failed; delta will start from empty cursor", "shard", sh, "err", derr)
		}
	}

	w, err := os.Create(*out)
	if err != nil {
		slog.Error("create output failed", "err", err)
		os.Exit(1)
	}
	defer w.Close()
	if _, err := f.WriteTo(w); err != nil {
		slog.Error("write snapshot failed", "err", err)
		os.Exit(1)
	}

	st := f.Stats()
	for name, sh := range st.Shards {
		summary.Shards = append(summary.Shards, shardSummary{
			Name:        name,
			Status:      "rebuilt",
			Names:       sh.EntryCount,
			Bytes:       sh.Bytes,
			FPR:         estimatedFPR(sh),
			CursorAfter: st.Provenance[name].Cursor,
		})
		slog.Info("shard built", "shard", name, "names", sh.EntryCount, "bytes", sh.Bytes, "bits", sh.BitSize, "hashes", sh.HashFunctions)
	}
	summary.AnyChanges = true
	summary.TotalBytes = st.TotalBytes
	summary.SnapPath = *out
	slog.Info("snapshot written", "out", *out, "total_bytes", st.TotalBytes)
}

func runApplyDelta(args []string) {
	fs := flag.NewFlagSet("apply-delta", flag.ExitOnError)
	ecosystems := fs.String("ecosystems", "npm", "comma-separated ecosystem list")
	in := fs.String("in", "", "input snapshot path (required)")
	out := fs.String("out", "snapshot.bin", "output snapshot path")
	baseURL := fs.String("base-url", "", "OSV base URL (empty = public)")
	summaryJSON := fs.String("summary", "", "write a JSON run summary here")
	summaryMD := fs.String("markdown", "", "write a markdown run summary here")
	_ = fs.Parse(args)

	if *in == "" {
		fmt.Fprintf(os.Stderr, "apply-delta: --in is required\n")
		os.Exit(1)
	}

	ctx := context.Background()
	shards := splitCSV(*ecosystems)
	summary := &runSummary{Operation: "apply-delta", StartedAt: time.Now()}
	defer func() {
		summary.FinishedAt = time.Now()
		writeSummary(summary, *summaryJSON, *summaryMD)
	}()

	inf, err := os.Open(*in)
	if err != nil {
		slog.Error("open input snapshot failed", "err", err)
		os.Exit(1)
	}
	f, err := filter.ReadFrom(inf)
	inf.Close()
	if err != nil {
		slog.Error("read snapshot failed", "err", err)
		os.Exit(1)
	}

	src := &osvhttp.Source{BaseURL: *baseURL, Ecosystems: shards}

	for _, sh := range shards {
		cursorBefore := f.ProvenanceCursor(sh)
		row := shardSummary{Name: sh, CursorBefore: cursorBefore, CursorAfter: cursorBefore, Status: "noop"}

		ids, newest, derr := src.Delta(ctx, sh, cursorBefore)
		if derr != nil {
			row.Status = "error"
			row.Error = derr.Error()
			summary.Shards = append(summary.Shards, row)
			slog.Error("delta fetch failed", "shard", sh, "err", derr)
			os.Exit(1)
		}
		if len(ids) == 0 {
			slog.Info("no delta", "shard", sh)
			summary.Shards = append(summary.Shards, row)
			continue
		}
		slog.Info("delta ids", "shard", sh, "count", len(ids))

		var keys []string
		for _, id := range ids {
			entries, ferr := src.FetchRecord(ctx, sh, id)
			if ferr != nil {
				slog.Warn("fetch record failed", "shard", sh, "id", id, "err", ferr)
				continue
			}
			for _, e := range entries {
				keys = append(keys, e.Key)
			}
		}

		added, aerr := f.AddKeys(sh, keys)
		if aerr != nil {
			row.Status = "error"
			row.Error = aerr.Error()
			summary.Shards = append(summary.Shards, row)
			slog.Error("add keys failed", "shard", sh, "err", aerr)
			os.Exit(1)
		}
		if newest != "" {
			f.SetProvenanceCursor(sh, newest)
			row.CursorAfter = newest
		}
		row.Status = "applied"
		row.DeltaIDs = len(ids)
		row.NewKeys = added
		st := f.Stats().Shards[sh]
		row.Names = st.EntryCount
		row.Bytes = st.Bytes
		row.FPR = estimatedFPR(st)
		summary.AnyChanges = true
		summary.Shards = append(summary.Shards, row)
		slog.Info("delta applied", "shard", sh, "ids", len(ids), "new_keys", added)
	}

	// Nothing advanced: skip the output entirely. The workflow reads this
	// absence as the signal to skip the artifact upload (same as fastvuln-fst).
	if !summary.AnyChanges {
		slog.Info("no changes — skipping snapshot write", "in", *in, "out", *out)
		return
	}

	outf, err := os.Create(*out)
	if err != nil {
		slog.Error("create output failed", "err", err)
		os.Exit(1)
	}
	defer outf.Close()
	if _, err := f.WriteTo(outf); err != nil {
		slog.Error("write snapshot failed", "err", err)
		os.Exit(1)
	}
	summary.TotalBytes = f.Stats().TotalBytes
	summary.SnapPath = *out
	slog.Info("snapshot written", "out", *out)
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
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
	fmt.Fprintf(&b, "## fastvuln-bloom — %s\n\n", s.Operation)

	switch {
	case !s.AnyChanges && s.Operation == "apply-delta":
		fmt.Fprintf(&b, "**Result:** no changes. Snapshot was not regenerated.\n\n")
	case s.Operation == "apply-delta":
		fmt.Fprintf(&b, "**Result:** changes applied, snapshot regenerated.\n\n")
	default:
		fmt.Fprintf(&b, "**Result:** snapshot rebuilt.\n\n")
	}
	if s.TotalBytes > 0 {
		fmt.Fprintf(&b, "**Total filter size:** %s\n\n", humanBytes(s.TotalBytes))
	}

	fmt.Fprintln(&b, "| Shard | Status | Δ advisory IDs | Δ new names | Total names | Bytes | Est. FPR | Cursor |")
	fmt.Fprintln(&b, "|---|---|---:|---:|---:|---:|---:|---|")
	shards := append([]shardSummary(nil), s.Shards...)
	sort.Slice(shards, func(i, j int) bool { return shards[i].Name < shards[j].Name })
	for _, sh := range shards {
		fmt.Fprintf(&b, "| `%s` | %s %s | %s | %s | %s | %s | %s | %s |\n",
			sh.Name, statusIcon(sh.Status), sh.Status,
			intOrDash(sh.DeltaIDs), intOrDash(sh.NewKeys), uintOrDash(sh.Names),
			bytesOrDash(sh.Bytes), fprOrDash(sh.FPR), cursorCell(sh.CursorBefore, sh.CursorAfter))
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

func cursorCell(before, after string) string {
	switch {
	case before == "" && after == "":
		return "—"
	case before == "" || before == after:
		return fmt.Sprintf("`%s`", after)
	default:
		return fmt.Sprintf("`%s` → `%s`", orDash(before), orDash(after))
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

func uintOrDash(n uint64) string {
	if n == 0 {
		return "—"
	}
	return fmt.Sprintf("%d", n)
}

// estimatedFPR returns the current expected false-positive rate from the live
// cardinality against the fixed bitset: (1 - e^(-k*n/m))^k. On a fresh build
// this ≈ the build-time target; after deltas it reflects the real drift (the
// bitset is fixed-size, so EntryCount growing raises the rate) — which a static
// target column would hide. See filter.AddKeys.
func estimatedFPR(st filter.ShardStats) float64 {
	if st.BitSize == 0 || st.HashFunctions == 0 {
		return st.EstimatedFPRate
	}
	k := float64(st.HashFunctions)
	n := float64(st.EntryCount)
	m := float64(st.BitSize)
	return math.Pow(1-math.Exp(-k*n/m), k)
}

func fprOrDash(f float64) string {
	if f == 0 {
		return "—"
	}
	return fmt.Sprintf("%.4g", f)
}

func bytesOrDash(n uint64) string {
	if n == 0 {
		return "—"
	}
	return humanBytes(n)
}

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
