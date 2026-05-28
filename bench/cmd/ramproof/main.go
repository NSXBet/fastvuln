// Command ramproof measures fastvuln's bloom-filter memory cost from three
// independent angles and emits a JSON report + a pprof heap profile.
//
//   Angle 1: Stats.TotalBytes  — what the lib claims (bitset cap / 8)
//   Angle 2: runtime.MemStats  — what the Go runtime *actually* allocates
//   Angle 3: math (n, p, k)    — the theoretical bloom-filter formula
//
// All three should agree to within a few percent. Divergence is a signal
// (silent regression in the filter package or library upgrade).
//
//   go run ./bench/cmd/ramproof [--source-dir=...] [--shards=...] [--fpr=0.001]
//   pprof bench/heap.pprof
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"runtime"
	"runtime/pprof"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln"
	"github.com/NSXBet/fastvuln/filter"
)

type shardReport struct {
	Shard           string  `json:"shard"`
	EntryCount      uint64  `json:"entry_count"`
	StatsBytes      uint64  `json:"stats_bytes"`        // angle 1
	TheoreticalKB   float64 `json:"theoretical_bytes"`  // angle 3 (computed from n, p)
	BitsPerElement  float64 `json:"bits_per_element"`
	HashFunctions   uint    `json:"hash_functions"`
	EstimatedFPRate float64 `json:"estimated_fp_rate"`
}

type report struct {
	Timestamp       time.Time `json:"timestamp"`
	GoVersion       string    `json:"go_version"`
	OS              string    `json:"os"`
	Arch            string    `json:"arch"`
	Shards          []string  `json:"shards"`
	SourceDigest    string    `json:"source_digest"`

	// Angle 1: lib's own bookkeeping (bitset cap).
	StatsTotalBytes uint64 `json:"stats_total_bytes"`

	// Angle 2: runtime.MemStats — actual Go heap reality.
	HeapInUseBeforeKB     uint64 `json:"heap_inuse_before_kb"`
	HeapInUseAfterKB      uint64 `json:"heap_inuse_after_kb"`
	HeapInUseDeltaKB      int64  `json:"heap_inuse_delta_kb"`
	HeapAllocBeforeKB     uint64 `json:"heap_alloc_before_kb"`
	HeapAllocAfterKB      uint64 `json:"heap_alloc_after_kb"`
	HeapAllocDeltaKB      int64  `json:"heap_alloc_delta_kb"`
	HeapObjectsDelta      int64  `json:"heap_objects_delta"`
	TotalAllocBytesByOp   uint64 `json:"total_alloc_bytes_by_op"`

	// 10 refresh cycles: detects leaks (heap should plateau, not grow).
	HeapInUseAfter10CyclesKB int64 `json:"heap_inuse_after_10_cycles_kb"`
	LeakKBOver10Cycles       int64 `json:"leak_kb_over_10_cycles"`

	// Angle 3: theoretical lower bound from bloom math.
	TheoreticalTotalBytes uint64 `json:"theoretical_total_bytes"`

	// Cross-angle reconciliation.
	StatsVsHeapRatio        float64 `json:"stats_vs_heap_ratio"`        // angle 1 / angle 2
	StatsVsTheoreticalRatio float64 `json:"stats_vs_theoretical_ratio"` // angle 1 / angle 3

	// Per-shard breakdown.
	PerShard []shardReport `json:"per_shard"`

	// Pointer to the pprof heap profile written alongside.
	HeapProfilePath string `json:"heap_profile_path"`
}

func main() {
	dir := flag.String("source-dir", "testdata/osv-fixtures", "static source directory")
	shardsCSV := flag.String("shards", "", "comma-separated shards (default: all in dir or default OSV ecos)")
	fpr := flag.Float64("fpr", 0.001, "false positive rate")
	out := flag.String("out", "", "report path (default: stdout)")
	profile := flag.String("profile", "bench/heap.pprof", "heap pprof output path")
	osv := flag.Bool("osv", false, "fetch from real OSV.dev (downloads ~MBs of data)")
	flag.Parse()

	if err := run(*dir, *shardsCSV, *fpr, *out, *profile, *osv); err != nil {
		fmt.Fprintln(os.Stderr, "ramproof:", err)
		os.Exit(1)
	}
}

func run(dir, shardsCSV string, fpr float64, outPath, profilePath string, useOSV bool) error {
	var src fastvuln.Source
	if useOSV {
		var shards []string
		if shardsCSV != "" {
			for _, s := range strings.Split(shardsCSV, ",") {
				shards = append(shards, strings.TrimSpace(s))
			}
		}
		src = &fastvuln.OSVHTTPSource{Ecosystems: shards, MaxRetries: 3}
	} else {
		src = &fastvuln.StaticSource{Root: dir}
	}

	cfg := fastvuln.BuildConfig{FalsePositiveRate: fpr}
	if shardsCSV != "" {
		for _, s := range strings.Split(shardsCSV, ",") {
			cfg.Shards = append(cfg.Shards, strings.TrimSpace(s))
		}
	}

	// ── Angle 2 baseline: heap before any allocation related to the build.
	before := snapshot()

	f, err := fastvuln.Build(context.Background(), cfg, src)
	if err != nil {
		return err
	}

	// Sample heap right after build with the filter still rooted.
	after := snapshot()

	// 10 refresh cycles to detect leaks.
	for i := 0; i < 10; i++ {
		nf, err := fastvuln.Build(context.Background(), cfg, src)
		if err != nil {
			return err
		}
		f = nf // keep latest reachable; previous becomes garbage
	}
	cycles := snapshot()

	// Force the filter to stay rooted across the GC above.
	if f == nil {
		return fmt.Errorf("nil filter (impossible)")
	}

	// Write heap profile for pprof.
	if err := os.MkdirAll("bench", 0o755); err == nil {
		if fp, err := os.Create(profilePath); err == nil {
			_ = pprof.WriteHeapProfile(fp)
			fp.Close()
		}
	}

	// ── Angle 3: theoretical from bloom math.
	//   m = -n * ln(p) / (ln 2)^2
	//   bytes = ceil(m / 8)
	per := make([]shardReport, 0, len(f.Shards()))
	var theoreticalTotal uint64
	for _, name := range f.Shards() {
		st := f.Stats().Shards[name]
		var theoretical float64
		if st.EntryCount > 0 {
			m := -float64(st.EntryCount) * math.Log(st.EstimatedFPRate) / (math.Ln2 * math.Ln2)
			theoretical = math.Ceil(m / 8)
		}
		theoreticalTotal += uint64(theoretical)
		var bpe float64
		if st.EntryCount > 0 {
			bpe = float64(st.BitSize) / float64(st.EntryCount)
		}
		per = append(per, shardReport{
			Shard:           name,
			EntryCount:      st.EntryCount,
			StatsBytes:      st.Bytes,
			TheoreticalKB:   theoretical,
			BitsPerElement:  bpe,
			HashFunctions:   st.HashFunctions,
			EstimatedFPRate: st.EstimatedFPRate,
		})
	}

	r := report{
		Timestamp:                time.Now().UTC(),
		GoVersion:                runtime.Version(),
		OS:                       runtime.GOOS,
		Arch:                     runtime.GOARCH,
		Shards:                   f.Shards(),
		SourceDigest:             f.Stats().SourceDigest,
		StatsTotalBytes:          f.Stats().TotalBytes,
		HeapInUseBeforeKB:        before.HeapInuse / 1024,
		HeapInUseAfterKB:         after.HeapInuse / 1024,
		HeapInUseDeltaKB:         int64(after.HeapInuse/1024) - int64(before.HeapInuse/1024),
		HeapAllocBeforeKB:        before.HeapAlloc / 1024,
		HeapAllocAfterKB:         after.HeapAlloc / 1024,
		HeapAllocDeltaKB:         int64(after.HeapAlloc/1024) - int64(before.HeapAlloc/1024),
		HeapObjectsDelta:         int64(after.HeapObjects) - int64(before.HeapObjects),
		TotalAllocBytesByOp:      after.TotalAlloc - before.TotalAlloc,
		HeapInUseAfter10CyclesKB: int64(cycles.HeapInuse / 1024),
		LeakKBOver10Cycles:       int64(cycles.HeapInuse/1024) - int64(after.HeapInuse/1024),
		TheoreticalTotalBytes:    theoreticalTotal,
		PerShard:                 per,
		HeapProfilePath:          profilePath,
	}
	heapDeltaBytes := uint64(r.HeapInUseDeltaKB * 1024)
	if heapDeltaBytes > 0 {
		r.StatsVsHeapRatio = float64(r.StatsTotalBytes) / float64(heapDeltaBytes)
	}
	if r.TheoreticalTotalBytes > 0 {
		r.StatsVsTheoreticalRatio = float64(r.StatsTotalBytes) / float64(r.TheoreticalTotalBytes)
	}

	// Keep f from being GC'd before we read MemStats.
	_, _ = f.MayContain(f.Shards()[0], "anchor-to-prevent-gc")
	_ = filter.ErrShardNotLoaded

	body, _ := json.MarshalIndent(r, "", "  ")
	if outPath != "" {
		return os.WriteFile(outPath, body, 0o644)
	}
	fmt.Println(string(body))
	return nil
}

func snapshot() runtime.MemStats {
	runtime.GC()
	runtime.GC() // second pass clears anything pending finalizers
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms
}
