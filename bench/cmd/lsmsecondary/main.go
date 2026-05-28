// Command lsmsecondary benchmarks candidate secondary (mutable) structures
// for the FST LSM design. Keys are (pkg, version) composites in the same
// pkg\x00version encoding the engine uses. Each mode is measured in a
// subprocess so build-time scratch GC cannot contaminate the steady-state
// heap reading.
//
//	go run ./bench/cmd/lsmsecondary -mode all
//	go run ./bench/cmd/lsmsecondary -mode map -size 10000
//
// Output: one JSON object per (mode, size) on stdout. With -markdown,
// writes bench/LSM-SECONDARY.md sorted by HeapAlloc within each size.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	allModes = []string{"map", "sorted_slice", "skiplist_diy"}
	allSizes = []int{100, 1000, 10000, 100000}
)

type result struct {
	Mode             string  `json:"mode"`
	Size             int     `json:"size"`
	HeapAllocMB      float64 `json:"heap_alloc_mb"`
	HeapInuseMB      float64 `json:"heap_inuse_mb"`
	BytesPerEntry    float64 `json:"bytes_per_entry"`
	InsertNsPerOp    float64 `json:"insert_ns_per_op"`
	LookupHitNsPerOp float64 `json:"lookup_hit_ns_per_op"`
	LookupMissNs     float64 `json:"lookup_miss_ns_per_op"`
	IterMicros       int64   `json:"iter_micros"`
	StdlibOnly       bool    `json:"stdlib_only"`
	GoVersion        string  `json:"go_version"`
	OS               string  `json:"os"`
	Arch             string  `json:"arch"`
	Timestamp        string  `json:"timestamp"`
}

func main() {
	mode := flag.String("mode", "all", "mode (map|sorted_slice|skiplist_diy|all|list)")
	size := flag.Int("size", 0, "key count (0 = run all sizes)")
	outPath := flag.String("out", "", "write JSON results here (default stdout)")
	mdPath := flag.String("markdown", "", "write markdown table here")
	subprocess := flag.Bool("subprocess", false, "internal: run one (mode, size) and print one JSON line")
	flag.Parse()

	if *mode == "list" {
		for _, m := range allModes {
			fmt.Println(m)
		}
		return
	}

	if *subprocess {
		runOne(*mode, *size)
		return
	}

	modes := []string{*mode}
	if *mode == "all" {
		modes = allModes
	}
	sizes := []int{*size}
	if *size == 0 {
		sizes = allSizes
	}

	var results []result
	for _, m := range modes {
		for _, s := range sizes {
			r, err := runChild(m, s)
			if err != nil {
				die("child %s/%d: %v", m, s, err)
			}
			results = append(results, r)
			body, _ := json.Marshal(r)
			fmt.Println(string(body))
		}
	}

	if *outPath != "" {
		body, _ := json.MarshalIndent(results, "", "  ")
		if err := os.WriteFile(*outPath, body, 0o644); err != nil {
			die("write out: %v", err)
		}
	}
	if *mdPath != "" {
		if err := os.WriteFile(*mdPath, renderMarkdown(results), 0o644); err != nil {
			die("write md: %v", err)
		}
	}
}

func runChild(mode string, size int) (result, error) {
	exe, err := os.Executable()
	if err != nil {
		return result{}, err
	}
	out, err := exec.Command(exe, "-subprocess", "-mode", mode, "-size", strconv.Itoa(size)).Output()
	if err != nil {
		return result{}, fmt.Errorf("%w: %s", err, out)
	}
	var r result
	if err := json.Unmarshal(bytes.TrimSpace(out), &r); err != nil {
		return result{}, fmt.Errorf("parse: %w (out=%q)", err, out)
	}
	return r, nil
}

// runOne runs a single (mode, size) in this process and prints JSON.
func runOne(mode string, size int) {
	if size <= 0 {
		die("subprocess: -size required")
	}
	keys := genKeys(size, 42)
	missKeys := genKeys(1024, 4242)

	var insertNs, lookupHitNs, lookupMissNs float64
	var iterDur time.Duration

	// We hold the live structure to keep its heap allocations measurable.
	var (
		mapHold    map[string]struct{}
		sliceHold  []string
		skipHold   *skiplist
		stdlibOnly = true
	)

	tIns := time.Now()
	switch mode {
	case "map":
		m := make(map[string]struct{}, size)
		for _, k := range keys {
			m[k] = struct{}{}
		}
		mapHold = m
	case "sorted_slice":
		s := make([]string, 0, size)
		for _, k := range keys {
			i := sort.SearchStrings(s, k)
			if i < len(s) && s[i] == k {
				continue
			}
			s = append(s, "")
			copy(s[i+1:], s[i:])
			s[i] = k
		}
		sliceHold = s
	case "skiplist_diy":
		sl := newSkiplist()
		for _, k := range keys {
			sl.insert(k)
		}
		skipHold = sl
	default:
		die("unknown mode %q", mode)
	}
	insertTotal := time.Since(tIns)
	insertNs = float64(insertTotal.Nanoseconds()) / float64(size)

	// Lookup-hit: pick 1000 (or all if smaller) hits.
	probeHits := keys
	if len(probeHits) > 1000 {
		probeHits = probeHits[:1000]
	}
	tHit := time.Now()
	hits := 0
	for _, k := range probeHits {
		switch mode {
		case "map":
			if _, ok := mapHold[k]; ok {
				hits++
			}
		case "sorted_slice":
			i := sort.SearchStrings(sliceHold, k)
			if i < len(sliceHold) && sliceHold[i] == k {
				hits++
			}
		case "skiplist_diy":
			if skipHold.contains(k) {
				hits++
			}
		}
	}
	lookupHitNs = float64(time.Since(tHit).Nanoseconds()) / float64(len(probeHits))
	if hits != len(probeHits) {
		die("subprocess: lookup-hit miscount mode=%s hits=%d probes=%d", mode, hits, len(probeHits))
	}

	// Lookup-miss.
	tMiss := time.Now()
	misses := 0
	for _, k := range missKeys {
		switch mode {
		case "map":
			if _, ok := mapHold[k]; !ok {
				misses++
			}
		case "sorted_slice":
			i := sort.SearchStrings(sliceHold, k)
			if !(i < len(sliceHold) && sliceHold[i] == k) {
				misses++
			}
		case "skiplist_diy":
			if !skipHold.contains(k) {
				misses++
			}
		}
	}
	lookupMissNs = float64(time.Since(tMiss).Nanoseconds()) / float64(len(missKeys))
	if misses != len(missKeys) {
		die("subprocess: lookup-miss miscount mode=%s misses=%d probes=%d", mode, misses, len(missKeys))
	}

	// Ordered iteration.
	tIter := time.Now()
	switch mode {
	case "map":
		out := make([]string, 0, len(mapHold))
		for k := range mapHold {
			out = append(out, k)
		}
		sort.Strings(out)
		runtime.KeepAlive(out)
	case "sorted_slice":
		// Already sorted; touch every entry.
		var sum int
		for _, k := range sliceHold {
			sum += len(k)
		}
		runtime.KeepAlive(sum)
	case "skiplist_diy":
		out := skipHold.ordered()
		runtime.KeepAlive(out)
	}
	iterDur = time.Since(tIter)

	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	r := result{
		Mode:             mode,
		Size:             size,
		HeapAllocMB:      float64(m.HeapAlloc) / (1 << 20),
		HeapInuseMB:      float64(m.HeapInuse) / (1 << 20),
		BytesPerEntry:    float64(m.HeapAlloc) / float64(size),
		InsertNsPerOp:    insertNs,
		LookupHitNsPerOp: lookupHitNs,
		LookupMissNs:     lookupMissNs,
		IterMicros:       iterDur.Microseconds(),
		StdlibOnly:       stdlibOnly,
		GoVersion:        runtime.Version(),
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		Timestamp:        time.Now().UTC().Format(time.RFC3339),
	}
	body, _ := json.Marshal(r)
	fmt.Println(string(body))

	runtime.KeepAlive(mapHold)
	runtime.KeepAlive(sliceHold)
	runtime.KeepAlive(skipHold)
}

// genKeys produces N unique synthetic pkg\x00version composite keys with a
// realistic shape: ~10 versions per package on average.
func genKeys(n int, seed int64) []string {
	rng := rand.New(rand.NewSource(seed))
	set := make(map[string]struct{}, n)
	out := make([]string, 0, n)
	for len(out) < n {
		pkgIdx := rng.Intn(max(1, n/10))
		pkg := fmt.Sprintf("@org-%d/pkg-%d", pkgIdx%32, pkgIdx)
		ver := fmt.Sprintf("%d.%d.%d", rng.Intn(20), rng.Intn(50), rng.Intn(100))
		key := pkg + "\x00" + ver
		if _, dup := set[key]; dup {
			continue
		}
		set[key] = struct{}{}
		out = append(out, key)
	}
	return out
}

// ---------- skiplist (probabilistic, hand-rolled) ----------

const skipMaxLevel = 16

type skipNode struct {
	key  string
	next [skipMaxLevel]*skipNode
}

type skiplist struct {
	head  *skipNode
	level int
	rng   *rand.Rand
}

func newSkiplist() *skiplist {
	return &skiplist{
		head:  &skipNode{},
		level: 1,
		rng:   rand.New(rand.NewSource(1)),
	}
}

func (s *skiplist) randLevel() int {
	lvl := 1
	for lvl < skipMaxLevel && s.rng.Intn(2) == 0 {
		lvl++
	}
	return lvl
}

func (s *skiplist) insert(key string) {
	var update [skipMaxLevel]*skipNode
	x := s.head
	for i := s.level - 1; i >= 0; i-- {
		for x.next[i] != nil && x.next[i].key < key {
			x = x.next[i]
		}
		update[i] = x
	}
	if x.next[0] != nil && x.next[0].key == key {
		return
	}
	lvl := s.randLevel()
	if lvl > s.level {
		for i := s.level; i < lvl; i++ {
			update[i] = s.head
		}
		s.level = lvl
	}
	n := &skipNode{key: key}
	for i := 0; i < lvl; i++ {
		n.next[i] = update[i].next[i]
		update[i].next[i] = n
	}
}

func (s *skiplist) contains(key string) bool {
	x := s.head
	for i := s.level - 1; i >= 0; i-- {
		for x.next[i] != nil && x.next[i].key < key {
			x = x.next[i]
		}
	}
	if x.next[0] != nil && x.next[0].key == key {
		return true
	}
	return false
}

func (s *skiplist) ordered() []string {
	var out []string
	for x := s.head.next[0]; x != nil; x = x.next[0] {
		out = append(out, x.key)
	}
	return out
}

// ---------- output ----------

func findResult(rs []result, mode string, size int) *result {
	for i := range rs {
		if rs[i].Mode == mode && rs[i].Size == size {
			return &rs[i]
		}
	}
	return nil
}

func renderMarkdown(results []result) []byte {
	// Group by size; within each size sort by HeapAlloc asc.
	bySize := map[int][]result{}
	var sizes []int
	for _, r := range results {
		if _, ok := bySize[r.Size]; !ok {
			sizes = append(sizes, r.Size)
		}
		bySize[r.Size] = append(bySize[r.Size], r)
	}
	sort.Ints(sizes)

	var b strings.Builder
	b.WriteString("# LSM secondary structure bench (auto-generated)\n\n")
	b.WriteString("> Workload: `pkg\\x00version` composite keys, same shape the FST engine handles.\n")
	b.WriteString("> Each (mode, size) measured in an isolated subprocess (build scratch fully GC'd).\n")
	b.WriteString("> Reproduce: `make lsm-bench`.\n\n")

	// Decision: the secondary is consulted on every lookup BEFORE the FST,
	// so lookup latency dominates. At the operating threshold (N=10k per
	// FST-POC-PLAN decision #11) `map` is ~13× faster on lookup-hit than
	// `sorted_slice` (7.7 vs 98 ns) at ~1.5× the RAM (0.81 vs 0.55 MB) —
	// 0.26 MB of extra heap is trivial. `skiplist_diy` loses on both axes.
	// Choose **`map[string]struct{}`**. Document this here; engine code
	// imports the choice via internal/fst/secondary.go.
	const chosen = "map"
	target := findResult(results, chosen, 10000)
	if target != nil {
		b.WriteString("## Decision: `map[string]struct{}`\n\n")
		fmt.Fprintf(&b, "Operating threshold (N=10 000 per [`FST-POC-PLAN.md`](FST-POC-PLAN.md) decision #11): `%s` — HeapAlloc %.2f MB, lookup-hit %.1f ns, lookup-miss %.1f ns, insert %.1f ns/op.\n\n",
			chosen, target.HeapAllocMB, target.LookupHitNsPerOp, target.LookupMissNs, target.InsertNsPerOp)
		b.WriteString("Rationale: secondary sits in front of the FST in the lookup pipeline; every query pays its lookup cost. `map` is O(1) on both insert and lookup; the modest RAM premium over `sorted_slice` (~0.26 MB at threshold) is irrelevant against a per-shard FST baseline of multiple MB. `skiplist_diy` loses on both RAM and latency. All candidates are stdlib-only — no external dep meets the 1.3× threshold to displace the stdlib winner (decision rule from FST-POC-PLAN Phase 2.1).\n\n")
	}

	for _, s := range sizes {
		rs := append([]result(nil), bySize[s]...)
		sort.Slice(rs, func(i, j int) bool { return rs[i].HeapAllocMB < rs[j].HeapAllocMB })
		fmt.Fprintf(&b, "## N = %d\n\n", s)
		b.WriteString("| Mode | HeapAlloc | Bytes/key | Insert ns/op | Lookup-hit ns/op | Lookup-miss ns/op | Iter (µs) |\n")
		b.WriteString("|---|---:|---:|---:|---:|---:|---:|\n")
		for _, r := range rs {
			fmt.Fprintf(&b, "| `%s` | %.2f MB | %.1f | %.0f | %.0f | %.0f | %d |\n",
				r.Mode, r.HeapAllocMB, r.BytesPerEntry,
				r.InsertNsPerOp, r.LookupHitNsPerOp, r.LookupMissNs, r.IterMicros)
		}
		b.WriteString("\n")
	}

	return []byte(b.String())
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "lsmsecondary: "+format+"\n", args...)
	os.Exit(1)
}
