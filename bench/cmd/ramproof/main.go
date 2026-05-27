// Command ramproof measures the RAM footprint of a fastvuln build over the
// checked-in OSV fixtures, plus 10 refresh cycles to surface leaks.
//
// Output: a JSON document on stdout. CI uploads this as an artifact and gates
// regressions vs the baseline (bench/ram-report.main.json).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/NSXBet/fastvuln"
)

type report struct {
	Timestamp           time.Time `json:"timestamp"`
	GoVersion           string    `json:"go_version"`
	OS                  string    `json:"os"`
	Arch                string    `json:"arch"`
	HeapBeforeBuildKB   uint64    `json:"heap_before_build_kb"`
	HeapAfterBuildKB    uint64    `json:"heap_after_build_kb"`
	BuildDeltaKB        int64     `json:"build_delta_kb"`
	HeapAfter10Cycles   uint64    `json:"heap_after_10_cycles_kb"`
	LeakKBOver10Cycles  int64     `json:"leak_kb_over_10_cycles"`
	FilterTotalBytes    uint64    `json:"filter_total_bytes"`
	FilterShards        []string  `json:"filter_shards"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ramproof:", err)
		os.Exit(1)
	}
}

func run() error {
	root := "testdata/osv-fixtures"
	if v := os.Getenv("FASTVULN_FIXTURES"); v != "" {
		root = v
	}
	src := &fastvuln.StaticSource{Root: root}

	heapBefore := sampleHeap()
	f, err := fastvuln.Build(context.Background(), fastvuln.BuildConfig{
		FalsePositiveRate: 0.001,
	}, src)
	if err != nil {
		return err
	}
	heapAfter := sampleHeap()

	// 10 refresh cycles in a row — the filter pointer drops, GC reclaims.
	for i := 0; i < 10; i++ {
		nf, err := fastvuln.Build(context.Background(), fastvuln.BuildConfig{
			FalsePositiveRate: 0.001,
		}, src)
		if err != nil {
			return err
		}
		f = nf
	}
	_ = f
	heapAfterCycles := sampleHeap()

	r := report{
		Timestamp:          time.Now().UTC(),
		GoVersion:          runtime.Version(),
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		HeapBeforeBuildKB:  heapBefore / 1024,
		HeapAfterBuildKB:   heapAfter / 1024,
		BuildDeltaKB:       int64(heapAfter/1024) - int64(heapBefore/1024),
		HeapAfter10Cycles:  heapAfterCycles / 1024,
		LeakKBOver10Cycles: int64(heapAfterCycles/1024) - int64(heapAfter/1024),
		FilterTotalBytes:   f.Stats().TotalBytes,
		FilterShards:       f.Shards(),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(&r)
}

func sampleHeap() uint64 {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapInuse
}
