// Command coldstart measures what a consumer pays to answer its first query:
// opening a bundle the in-memory way (read the tar into the heap, fst.Open)
// against opening an unpacked bundle directory (fst.OpenDir, memory-mapped).
// Run it once per mode, in separate processes, so each RSS is its own.
//
//	go run ./bench/cmd/coldstart -bundle b.tar -mode heap
//	go run ./bench/cmd/coldstart -bundle b.tar -mode dir -dir /tmp/db
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
)

type result struct {
	Mode       string  `json:"mode"`
	OpenMs     float64 `json:"open_ms"`
	FirstUs    float64 `json:"first_lookup_us"`
	Verdict    string  `json:"verdict"`
	Matches    int     `json:"matches"`
	RSSMiB     float64 `json:"rss_mib"`
	HeapMiB    float64 `json:"heap_inuse_mib"`
	Shards     int     `json:"shards"`
	DirExisted bool    `json:"dir_existed,omitempty"`
}

func main() {
	bundle := flag.String("bundle", "", "bundle tar")
	mode := flag.String("mode", "heap", "heap | dir")
	dir := flag.String("dir", "", "bundle directory for -mode dir (created from -bundle if absent, untimed)")
	shard := flag.String("shard", "npm", "query shard")
	pkg := flag.String("pkg", "lodash", "query package")
	ver := flag.String("ver", "4.17.20", "query version")
	flag.Parse()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	r := result{Mode: *mode}
	var e *fst.Engine
	var err error
	switch *mode {
	case "heap":
		m := readShards(*bundle)
		start := time.Now()
		e, err = fst.Open(context.Background(), fst.Config{Shards: m, RefreshInterval: time.Hour, Logger: logger}, &fst.FileBundleSource{Path: *bundle})
		r.OpenMs = ms(time.Since(start))
	case "dir":
		if _, statErr := os.Stat(*dir); statErr == nil {
			r.DirExisted = true
		} else {
			f, err := os.Open(*bundle)
			check(err)
			_, err = fst.WriteBundleDir(f, *dir)
			check(err)
			_ = f.Close()
		}
		runtime.GC()
		start := time.Now()
		e, err = fst.OpenDir(*dir, nil, logger)
		r.OpenMs = ms(time.Since(start))
	default:
		check(fmt.Errorf("unknown mode %q", *mode))
	}
	check(err)
	defer e.Close()

	start := time.Now()
	v, matches := e.Lookup(*shard, *pkg, *ver)
	r.FirstUs = float64(time.Since(start).Nanoseconds()) / 1e3
	r.Verdict, r.Matches, r.Shards = v.String(), len(matches), len(e.Shards())

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	r.HeapMiB = float64(ms.HeapInuse) / (1 << 20)
	r.RSSMiB = rssMiB()
	out, _ := json.Marshal(r)
	fmt.Println(string(out))
}

// readShards lists the bundle's shards (fst.Open needs them named).
func readShards(path string) []string {
	f, err := os.Open(path)
	check(err)
	defer f.Close()
	m, _, err := fst.UnpackBundle(f)
	check(err)
	return m.Shards
}

func rssMiB() float64 {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if rest, ok := strings.CutPrefix(s.Text(), "VmRSS:"); ok {
			kb, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(rest), " kB"))
			return float64(kb) / 1024
		}
	}
	return 0
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1e3 }

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
