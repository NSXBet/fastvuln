// Command ramcompare measures the in-memory cost of representing an OSV
// ecosystem's COMPLETE vulnerable-range catalog several different ways.
//
// Every representation here covers 100% of the shard's advisories — every CVE,
// range-only and enumerated alike. Partial-coverage shortcuts (name-only sets,
// enumerated-(pkg,version) pairs, probabilistic filters) are deliberately NOT
// measured: they don't answer the problem (see docs/adr/0001-fst-engine.md), so
// the only thing worth comparing is SIZE PER SHARD among full-catalog options.
//
//	go run ./bench/cmd/ramcompare -mode list                 # available modes
//	go run ./bench/cmd/ramcompare -mode all -ecosystem npm   # every mode, one shard
//	go run ./bench/cmd/ramcompare -mode marisa_ranges -ecosystem npm
//	go run ./bench/cmd/ramcompare -ecosystem all             # every shard, the engine
//	BENCH_CACHE=/tmp/osvcache go run ./bench/cmd/ramcompare ...
//
// Output: one JSON object per mode on stdout, plus a markdown table when
// -markdown is set. Each mode runs in its own subprocess so build-time scratch
// can't contaminate the steady-state heap reading.
package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/NSXBet/fbr-collections/pkg/marisa"
	"github.com/blevesearch/vellum"
)

const osvBaseURL = "https://osv-vulnerabilities.storage.googleapis.com"

type osvRecord struct {
	ID       string `json:"id"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced,omitempty"`
				Fixed        string `json:"fixed,omitempty"`
				LastAffected string `json:"last_affected,omitempty"`
			} `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions,omitempty"`
	} `json:"affected"`
}

type modeResult struct {
	Mode             string  `json:"mode"`
	Ecosystem        string  `json:"ecosystem"`
	Entries          int     `json:"entries"` // ranges (or records, for rawjson)
	HeapAllocMB      float64 `json:"heap_alloc_mb"`
	HeapInuseMB      float64 `json:"heap_inuse_mb"`
	SerializedMB     float64 `json:"serialized_mb,omitempty"`
	BuildMillis      int64   `json:"build_ms"`
	BytesPerEntry    float64 `json:"bytes_per_entry,omitempty"`
	Notes            string  `json:"notes,omitempty"`
	GoVersion        string  `json:"go_version"`
	OS               string  `json:"os"`
	Arch             string  `json:"arch"`
	DatasetSizeBytes int64   `json:"dataset_size_bytes"`
	Timestamp        string  `json:"timestamp"`
}

// All modes cover 100% of the shard's advisories. marisa_ranges is the engine that
// ships; the others are reference points (the vellum FST it replaced, the same
// full range set held naively, and the raw OSV dump held as-is).
var allModes = []string{"baseline", "marisa_ranges", "fst_ranges", "slice_ranges", "map_ranges", "rawjson"}

func main() {
	mode := flag.String("mode", "all", "mode to run (or 'all', or 'list')")
	eco := flag.String("ecosystem", "npm", "OSV ecosystem shard")
	cacheDir := flag.String("cache", defaultCache(), "cache directory for OSV dump")
	outPath := flag.String("out", "", "write JSON results here (default stdout)")
	mdPath := flag.String("markdown", "", "write markdown table here when running -mode all")
	subprocess := flag.Bool("subprocess", false, "internal: actually run a single mode and print one JSON line")
	flag.Parse()

	if *mode == "list" {
		for _, m := range allModes {
			fmt.Println(m)
		}
		return
	}

	// Multi-shard driver discovers shards from the ecosystem index and measures
	// the engine (marisa_ranges) per shard plus the all-shards-in-one-process
	// aggregate — the realistic production footprint.
	if *eco == "all" && !*subprocess {
		runMultiShard(*cacheDir, *outPath, *mdPath, nil)
		return
	}
	if strings.Contains(*eco, ",") && !*subprocess {
		subset := strings.Split(*eco, ",")
		for i, s := range subset {
			subset[i] = strings.TrimSpace(s)
		}
		runMultiShard(*cacheDir, *outPath, *mdPath, subset)
		return
	}

	if *subprocess && *mode == "marisa_ranges_aggregate" {
		runRangesAggregate(*cacheDir, *eco)
		return
	}

	dir, totalBytes, err := ensureDataset(*eco, *cacheDir)
	if err != nil {
		die("dataset: %v", err)
	}

	if *subprocess {
		runSingleMode(*mode, *eco, dir, totalBytes)
		return
	}

	modes := []string{*mode}
	if *mode == "all" {
		modes = allModes
	}

	results := make([]modeResult, 0, len(modes))
	for _, m := range modes {
		r, err := runChild(m, *eco, *cacheDir)
		if err != nil {
			die("child %s: %v", m, err)
		}
		results = append(results, r)
		body, _ := json.Marshal(r)
		fmt.Println(string(body))
	}

	if *outPath != "" {
		body, _ := json.MarshalIndent(results, "", "  ")
		if err := os.WriteFile(*outPath, body, 0o644); err != nil {
			die("write out: %v", err)
		}
	}
	if *mdPath != "" {
		if err := os.WriteFile(*mdPath, renderMarkdown(*eco, results), 0o644); err != nil {
			die("write md: %v", err)
		}
	}
}

func listEcosystems(cache string) ([]string, error) {
	cached := filepath.Join(cache, "ecosystems.txt")
	if b, err := os.ReadFile(cached); err == nil {
		return parseEcosystems(b), nil
	}
	resp, err := http.Get(osvBaseURL + "/ecosystems.txt")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	_ = os.MkdirAll(cache, 0o755)
	_ = os.WriteFile(cached, body, 0o644)
	return parseEcosystems(body), nil
}

func parseEcosystems(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.EqualFold(line, "[EMPTY]") {
			continue
		}
		// OSV lists subvariants like "Debian:11"; the all.zip lives at the
		// parent. Keep the canonical top-level names only.
		if strings.Contains(line, ":") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// runMultiShard downloads every ecosystem, measures the engine (marisa_ranges) per
// shard, and runs one aggregate subprocess that loads every shard's engine into
// a single process — the realistic production memory footprint. When `only` is
// non-nil it restricts to that subset (case-insensitive).
func runMultiShard(cache, outPath, mdPath string, only []string) {
	ecos, err := listEcosystems(cache)
	if err != nil {
		die("list ecosystems: %v", err)
	}
	if only != nil {
		want := map[string]bool{}
		for _, s := range only {
			want[strings.ToLower(s)] = true
		}
		filtered := ecos[:0:0]
		for _, e := range ecos {
			if want[strings.ToLower(e)] {
				filtered = append(filtered, e)
			}
		}
		seen := map[string]bool{}
		for _, e := range filtered {
			seen[strings.ToLower(e)] = true
		}
		for _, s := range only {
			if !seen[strings.ToLower(s)] {
				fmt.Fprintf(os.Stderr, "warning: ecosystem %q not in OSV index, skipping\n", s)
			}
		}
		ecos = filtered
	}
	fmt.Fprintf(os.Stderr, "Discovered %d ecosystems\n", len(ecos))

	shards := make([]shardRun, 0, len(ecos))
	for i, eco := range ecos {
		fmt.Fprintf(os.Stderr, "[%d/%d] %s ...\n", i+1, len(ecos), eco)
		if _, _, err := ensureDataset(eco, cache); err != nil {
			fmt.Fprintf(os.Stderr, "  skip %s: %v\n", eco, err)
			continue
		}
		r, err := runChild("marisa_ranges", eco, cache)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %s/marisa_ranges failed: %v\n", eco, err)
			continue
		}
		shards = append(shards, shardRun{Ecosystem: eco, ZipBytes: r.DatasetSizeBytes, Engine: r})
		fmt.Fprintf(os.Stderr, "    ranges=%d HeapAlloc=%.2f MB serialized=%.2f MB\n",
			r.Entries, r.HeapAllocMB, r.SerializedMB)
	}

	scopeArg := "all"
	if only != nil {
		scopeArg = strings.Join(only, ",")
	}
	fmt.Fprintln(os.Stderr, "Running marisa_ranges_aggregate (every shard's engine in one process)...")
	rangesAgg, err := runChild("marisa_ranges_aggregate", scopeArg, cache)
	if err != nil {
		die("ranges aggregate: %v", err)
	}
	fmt.Fprintf(os.Stderr, "  marisa_ranges_aggregate HeapAlloc=%.2f MB HeapInuse=%.2f MB serialized=%.2f MB ranges=%d\n",
		rangesAgg.HeapAllocMB, rangesAgg.HeapInuseMB, rangesAgg.SerializedMB, rangesAgg.Entries)

	if outPath != "" {
		body, _ := json.MarshalIndent(map[string]any{
			"shards":           shards,
			"ranges_aggregate": rangesAgg,
		}, "", "  ")
		if err := os.WriteFile(outPath, body, 0o644); err != nil {
			die("write out: %v", err)
		}
	}
	if mdPath != "" {
		if err := os.WriteFile(mdPath, renderMultiShardMarkdown(shards, rangesAgg), 0o644); err != nil {
			die("write md: %v", err)
		}
	}
}

// runRangesAggregate (subprocess): build the engine for every cached shard, keep
// them all live, and report combined HeapAlloc — the production-pod footprint.
func runRangesAggregate(cache, scope string) {
	ecos, err := listEcosystems(cache)
	if err != nil {
		die("list ecosystems: %v", err)
	}
	if scope != "" && scope != "all" {
		want := map[string]bool{}
		for _, s := range strings.Split(scope, ",") {
			want[strings.ToLower(strings.TrimSpace(s))] = true
		}
		filtered := ecos[:0:0]
		for _, e := range ecos {
			if want[strings.ToLower(e)] {
				filtered = append(filtered, e)
			}
		}
		ecos = filtered
	}
	type held struct {
		eco string
		rb  buildRangesResult
	}
	heldShards := make([]held, 0, len(ecos))
	totalRanges := 0
	totalSerialized := 0
	totalZip := int64(0)
	t0 := time.Now()
	for _, eco := range ecos {
		dir := filepath.Join(cache, eco, "extracted")
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		totalZip += dirSize(dir)
		rb := buildRangesIndex(dir, eco, false)
		if rb.totalRanges == 0 {
			continue
		}
		heldShards = append(heldShards, held{eco: eco, rb: rb})
		totalRanges += rb.totalRanges
		totalSerialized += len(rb.fstBytes) + len(rb.blob) +
			len(rb.verDictBody) + 4*len(rb.verDictAnchors) +
			len(rb.advDictBody) + 4*len(rb.advDictAnchors)
	}
	buildMs := time.Since(t0).Milliseconds()

	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	aggEco := "all"
	if scope != "" && scope != "all" {
		aggEco = scope
	}
	r := modeResult{
		Mode:             "marisa_ranges_aggregate",
		Ecosystem:        aggEco,
		Entries:          totalRanges,
		HeapAllocMB:      float64(m.HeapAlloc) / (1 << 20),
		HeapInuseMB:      float64(m.HeapInuse) / (1 << 20),
		SerializedMB:     float64(totalSerialized) / (1 << 20),
		BuildMillis:      buildMs,
		Notes:            fmt.Sprintf("%d shards loaded simultaneously", len(heldShards)),
		GoVersion:        runtime.Version(),
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		DatasetSizeBytes: totalZip,
		Timestamp:        time.Now().UTC().Format(time.RFC3339),
	}
	if totalRanges > 0 {
		r.BytesPerEntry = float64(m.HeapAlloc) / float64(totalRanges)
	}
	body, _ := json.Marshal(r)
	fmt.Println(string(body))

	runtime.KeepAlive(heldShards)
}

func runChild(mode, eco, cache string) (modeResult, error) {
	exe, err := os.Executable()
	if err != nil {
		return modeResult{}, err
	}
	out, err := exec.Command(exe, "-subprocess", "-mode", mode, "-ecosystem", eco, "-cache", cache).Output()
	if err != nil {
		return modeResult{}, fmt.Errorf("%w: %s", err, out)
	}
	var r modeResult
	if err := json.Unmarshal(bytes.TrimSpace(out), &r); err != nil {
		return modeResult{}, fmt.Errorf("parse: %w (out=%q)", err, out)
	}
	return r, nil
}

// runSingleMode measures one full-coverage representation in isolation.
func runSingleMode(mode, eco, dir string, totalBytes int64) {
	t0 := time.Now()

	var (
		rawJSONBuf  [][]byte
		sliceRanges []extractedRange
		mapRanges   map[string][]extractedRange
		rb          buildRangesResult
		entries     int
		notes       string
	)

	switch mode {
	case "baseline":
		notes = "go runtime overhead with the dataset on disk but nothing loaded (floor)"
	case "rawjson":
		rawJSONBuf = loadAllRaw(dir)
		entries = len(rawJSONBuf)
		notes = "every OSV record body in []byte — the full catalog held as-is (worst case)"
	case "slice_ranges":
		sliceRanges, _, _ = extractRanges(dir, eco)
		entries = len(sliceRanges)
		notes = "every vulnerable range in a flat []struct (full coverage, no lookup index)"
	case "map_ranges":
		raw, _, _ := extractRanges(dir, eco)
		mapRanges = make(map[string][]extractedRange, len(raw))
		for _, r := range raw {
			mapRanges[r.pkg] = append(mapRanges[r.pkg], r)
		}
		entries = len(raw)
		notes = "every vulnerable range in map[pkg][]struct (full coverage, naive Go map)"
	case "marisa_ranges":
		rb = buildRangesIndex(dir, eco, false)
		entries = rb.totalRanges
		notes = fmt.Sprintf("the engine: MARISA trie(pkg)→packed ranges blob + front-coded dicts; %d pkgs, %d versions, %d advisories",
			rb.numPkgs, rb.numVersions, rb.numAdvisories)
	case "fst_ranges":
		rb = buildRangesIndex(dir, eco, true)
		entries = rb.totalRanges
		notes = "the engine before ADR-0023: vellum FST(pkg)→the same ranges blob and dicts"
	default:
		die("unknown mode %q", mode)
	}

	buildMs := time.Since(t0).Milliseconds()

	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	var serialized int
	switch mode {
	case "rawjson":
		for _, b := range rawJSONBuf {
			serialized += len(b)
		}
	case "marisa_ranges", "fst_ranges":
		serialized = len(rb.fstBytes) + len(rb.blob) +
			len(rb.verDictBody) + 4*len(rb.verDictAnchors) +
			len(rb.advDictBody) + 4*len(rb.advDictAnchors)
	}

	r := modeResult{
		Mode:             mode,
		Ecosystem:        eco,
		Entries:          entries,
		HeapAllocMB:      float64(m.HeapAlloc) / (1 << 20),
		HeapInuseMB:      float64(m.HeapInuse) / (1 << 20),
		SerializedMB:     float64(serialized) / (1 << 20),
		BuildMillis:      buildMs,
		Notes:            notes,
		GoVersion:        runtime.Version(),
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		DatasetSizeBytes: totalBytes,
		Timestamp:        time.Now().UTC().Format(time.RFC3339),
	}
	if entries > 0 {
		r.BytesPerEntry = float64(m.HeapAlloc) / float64(entries)
	}
	body, _ := json.Marshal(r)
	fmt.Println(string(body))

	runtime.KeepAlive(rawJSONBuf)
	runtime.KeepAlive(sliceRanges)
	runtime.KeepAlive(mapRanges)
	runtime.KeepAlive(rb)
}

// buildRangesResult holds the artifacts of the range-aware index for one shard.
type buildRangesResult struct {
	fstBytes       []byte
	fst            *marisa.Trie
	vfst           *vellum.FST // fst_ranges only
	blob           []byte
	verDictBody    []byte
	verDictAnchors []uint32
	advDictBody    []byte
	advDictAnchors []uint32
	numPkgs        int
	numVersions    int
	numAdvisories  int
	totalRanges    int
}

// extractedRange is a single OSV-derived vulnerable interval for one package.
type extractedRange struct {
	pkg   string
	intro string
	fixed string
	kind  uint8 // 0=fixed (exclusive), 1=last_affected (inclusive), 2=point
	adv   string
}

// extractRanges walks the OSV dump for `eco` and emits one extractedRange per
// vulnerable interval — covering both `affected[].ranges[].events[]` (the
// range-only advisories, ~92% of npm) and `affected[].versions[]` (enumerated).
// This is the COMPLETE catalog for the shard. Distro-style compound names like
// "Ubuntu:22.04" fold into the parent shard.
func extractRanges(dir, eco string) (ranges []extractedRange, advisoriesWithRanges, advisoriesTotalForEco int) {
	walk(dir, func(b []byte) {
		var r osvRecord
		if json.Unmarshal(b, &r) != nil {
			return
		}
		matched := false
		emitted := false
		for _, a := range r.Affected {
			pkgEco := a.Package.Ecosystem
			if pkgEco != eco && !strings.HasPrefix(pkgEco, eco+":") {
				continue
			}
			matched = true
			for _, rg := range a.Ranges {
				var intro string
				introSet := false
				for _, e := range rg.Events {
					switch {
					case e.Introduced != "":
						if introSet {
							ranges = append(ranges, extractedRange{a.Package.Name, intro, "", 0, r.ID})
							emitted = true
						}
						intro = e.Introduced
						if intro == "0" {
							intro = ""
						}
						introSet = true
					case e.Fixed != "":
						ranges = append(ranges, extractedRange{a.Package.Name, intro, e.Fixed, 0, r.ID})
						emitted = true
						introSet = false
						intro = ""
					case e.LastAffected != "":
						ranges = append(ranges, extractedRange{a.Package.Name, intro, e.LastAffected, 1, r.ID})
						emitted = true
						introSet = false
						intro = ""
					}
				}
				if introSet {
					ranges = append(ranges, extractedRange{a.Package.Name, intro, "", 0, r.ID})
					emitted = true
				}
			}
			for _, v := range a.Versions {
				if v == "" {
					continue
				}
				ranges = append(ranges, extractedRange{a.Package.Name, v, v, 2, r.ID})
				emitted = true
			}
		}
		if matched {
			advisoriesTotalForEco++
		}
		if emitted {
			advisoriesWithRanges++
		}
	})
	return ranges, advisoriesWithRanges, advisoriesTotalForEco
}

// buildRangesIndex constructs the engine's index for one shard: a MARISA trie
// over package names with the end of each row of a concatenated per-package
// range blob (or, with useVellum, the vellum FST it replaced, with values
// packed as offset<<24 | len), plus front-coded version and advisory dictionaries
// that the range tuples reference by uvarint ID.
func buildRangesIndex(dir, eco string, useVellum bool) buildRangesResult {
	raw, _, _ := extractRanges(dir, eco)

	versionSet := make(map[string]struct{})
	advSet := make(map[string]struct{})
	pkgSet := make(map[string]struct{})
	for _, r := range raw {
		if r.intro != "" {
			versionSet[r.intro] = struct{}{}
		}
		if r.fixed != "" {
			versionSet[r.fixed] = struct{}{}
		}
		advSet[r.adv] = struct{}{}
		pkgSet[r.pkg] = struct{}{}
	}
	versions := sortedKeys(versionSet)
	advs := sortedKeys(advSet)
	pkgs := sortedKeys(pkgSet)

	verID := make(map[string]uint32, len(versions))
	for i, v := range versions {
		verID[v] = uint32(i + 1)
	}
	advID := make(map[string]uint32, len(advs))
	for i, a := range advs {
		advID[a] = uint32(i)
	}

	byPkg := make(map[string][]extractedRange, len(pkgs))
	for _, r := range raw {
		byPkg[r.pkg] = append(byPkg[r.pkg], r)
	}

	// The engine's fst.bin (internal/fst/index.go): a MARISA trie over the
	// names, rows of ranges.bin in key-ID order, and the end of each row.
	fst, err := marisa.BuildStrings(pkgs, &marisa.Options{Levels: 1, CacheDivisor: 16})
	if err != nil {
		die("marisa build: %v", err)
	}
	order := make([]string, 0, len(pkgs))
	if useVellum {
		order = pkgs
	} else {
		for _, k := range fst.All() {
			order = append(order, string(k))
		}
	}
	var blob bytes.Buffer
	tmp := make([]byte, binary.MaxVarintLen64)
	ends := make([]uint64, 0, len(pkgs))
	for _, p := range order {
		rs := byPkg[p]
		sort.Slice(rs, func(i, j int) bool {
			ai, bi := verID[rs[i].intro], verID[rs[j].intro]
			if ai != bi {
				return ai < bi
			}
			af, bf := verID[rs[i].fixed], verID[rs[j].fixed]
			if af != bf {
				return af < bf
			}
			if rs[i].kind != rs[j].kind {
				return rs[i].kind < rs[j].kind
			}
			return advID[rs[i].adv] < advID[rs[j].adv]
		})
		n := binary.PutUvarint(tmp, uint64(len(rs)))
		blob.Write(tmp[:n])
		for _, r := range rs {
			n = binary.PutUvarint(tmp, uint64(verID[r.intro]))
			blob.Write(tmp[:n])
			n = binary.PutUvarint(tmp, uint64(verID[r.fixed]))
			blob.Write(tmp[:n])
			blob.WriteByte(r.kind)
			n = binary.PutUvarint(tmp, uint64(advID[r.adv]))
			blob.Write(tmp[:n])
		}
		ends = append(ends, uint64(blob.Len()))
	}
	var fstBytes []byte
	var vfst *vellum.FST
	if useVellum {
		fst = nil
		fstBytes, vfst = buildVellum(order, ends)
	} else {
		fstBytes = encodePkgIndex(fst, ends)
		// Hold the trie the way the engine does: loaded in place from fst.bin.
		fst, err = marisa.Load(fstBytes[8 : 8+binary.LittleEndian.Uint64(fstBytes)])
		if err != nil {
			die("marisa load: %v", err)
		}
	}

	verBody, verAnchors := buildFrontCoded(versions, 8)
	advBody, advAnchors := buildFrontCoded(advs, 8)

	return buildRangesResult{
		fstBytes:       fstBytes,
		fst:            fst,
		vfst:           vfst,
		blob:           blob.Bytes(),
		verDictBody:    verBody,
		verDictAnchors: verAnchors,
		advDictBody:    advBody,
		advDictAnchors: advAnchors,
		numPkgs:        len(pkgs),
		numVersions:    len(versions),
		numAdvisories:  len(advs),
		totalRanges:    len(raw),
	}
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func loadAllRaw(dir string) [][]byte {
	var out [][]byte
	walk(dir, func(b []byte) {
		cp := make([]byte, len(b))
		copy(cp, b)
		out = append(out, cp)
	})
	return out
}

func walk(dir string, fn func([]byte)) {
	files, err := os.ReadDir(dir)
	if err != nil {
		die("read dir: %v", err)
	}
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			continue
		}
		fn(b)
	}
}

// buildFrontCoded returns a sorted dictionary in bucket-front-coded form (every
// `bucket`-th key verbatim as an anchor; keys between are (sharedLen, suffix)).
func buildFrontCoded(keys []string, bucket int) (body []byte, anchors []uint32) {
	var buf bytes.Buffer
	tmp := make([]byte, binary.MaxVarintLen32*2)
	var prev string
	for i, k := range keys {
		if i%bucket == 0 {
			anchors = append(anchors, uint32(buf.Len()))
			n := binary.PutUvarint(tmp, uint64(len(k)))
			buf.Write(tmp[:n])
			buf.WriteString(k)
		} else {
			shared := commonPrefix(prev, k)
			n := binary.PutUvarint(tmp, uint64(shared))
			n2 := binary.PutUvarint(tmp[n:], uint64(len(k)-shared))
			buf.Write(tmp[:n+n2])
			buf.WriteString(k[shared:])
		}
		prev = k
	}
	return buf.Bytes(), anchors
}

func commonPrefix(a, b string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}

func ensureDataset(eco, cache string) (dir string, total int64, err error) {
	dir = filepath.Join(cache, eco, "extracted")
	if st, statErr := os.Stat(dir); statErr == nil && st.IsDir() {
		total = dirSize(dir)
		return dir, total, nil
	}
	if err = os.MkdirAll(filepath.Join(cache, eco), 0o755); err != nil {
		return "", 0, err
	}
	zipPath := filepath.Join(cache, eco, "all.zip")
	if _, err = os.Stat(zipPath); err != nil {
		u := fmt.Sprintf("%s/%s/all.zip", osvBaseURL, url.PathEscape(eco))
		fmt.Fprintf(os.Stderr, "downloading %s ...\n", u)
		if err = download(u, zipPath); err != nil {
			return "", 0, fmt.Errorf("download: %w", err)
		}
	}
	if err = unzip(zipPath, dir); err != nil {
		return "", 0, fmt.Errorf("unzip: %w", err)
	}
	total = dirSize(dir)
	return dir, total, nil
}

func download(url, dst string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, resp.Body)
	return err
}

func unzip(zipPath, dst string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	for _, f := range r.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.Create(filepath.Join(dst, filepath.Base(f.Name)))
		if err != nil {
			rc.Close()
			return err
		}
		if _, err := io.Copy(out, rc); err != nil {
			out.Close()
			rc.Close()
			return err
		}
		out.Close()
		rc.Close()
	}
	return nil
}

func dirSize(dir string) int64 {
	var total int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

func defaultCache() string {
	if v := os.Getenv("BENCH_CACHE"); v != "" {
		return v
	}
	return filepath.Join(os.TempDir(), "fastvuln-ramcompare-cache")
}

func renderMarkdown(eco string, results []modeResult) []byte {
	// Smallest first so the engine leads and the raw dump trails.
	sort.SliceStable(results, func(i, j int) bool { return results[i].HeapAllocMB < results[j].HeapAllocMB })

	var b strings.Builder
	fmt.Fprintf(&b, "# RAM comparison — OSV `%s` shard, full catalog (auto-generated)\n\n", eco)
	fmt.Fprintln(&b, "> Every representation below holds the **complete** set of vulnerable"+
		" version ranges for the shard — 100% of advisories, every CVE, range-only"+
		" and enumerated alike. They are all deterministic and registry-free; the"+
		" only thing that differs is **in-memory size**. `marisa_ranges` is the engine"+
		" that ships ([ADR-0023](../../../docs/adr/0023-marisa-package-index.md)) and"+
		" `fst_ranges` the vellum FST it replaced; the rest are reference points — the same range set held naively in a"+
		" Go slice/map, and the raw OSV dump held as-is.")
	fmt.Fprintln(&b)
	if len(results) > 0 {
		r := results[0]
		fmt.Fprintf(&b, "_Go %s on %s/%s · dataset %d bytes uncompressed · generated %s_\n\n",
			r.GoVersion, r.OS, r.Arch, r.DatasetSizeBytes, r.Timestamp)
	}

	fmt.Fprintln(&b, "| Representation | Entries | HeapAlloc | HeapInuse | Serialized | Bytes/entry | Build (ms) | Notes |")
	fmt.Fprintln(&b, "|---|---:|---:|---:|---:|---:|---:|---|")
	for _, r := range results {
		ser := "—"
		if r.SerializedMB > 0 {
			ser = fmt.Sprintf("%.2f MB", r.SerializedMB)
		}
		bpe := "—"
		if r.BytesPerEntry > 0 {
			bpe = fmt.Sprintf("%.1f", r.BytesPerEntry)
		}
		// rawjson holds whole OSV records; everything else holds vulnerable
		// ranges. Label the unit so the counts aren't mistaken for each other.
		entries := "—"
		if r.Entries > 0 {
			unit := "ranges"
			if r.Mode == "rawjson" {
				unit = "records"
			}
			entries = fmt.Sprintf("%d %s", r.Entries, unit)
		}
		fmt.Fprintf(&b, "| `%s` | %s | %.2f MB | %.2f MB | %s | %s | %d | %s |\n",
			r.Mode, entries, r.HeapAllocMB, r.HeapInuseMB, ser, bpe, r.BuildMillis, r.Notes)
	}
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "## Reproduce")
	fmt.Fprintln(&b, "```bash")
	fmt.Fprintln(&b, "mise run ram-compare                                     # all modes, npm shard")
	fmt.Fprintln(&b, "RAMCOMPARE_ECO=PyPI mise run ram-compare                 # different shard")
	fmt.Fprintln(&b, "mise run ram-compare-all                                 # every OSV shard, the engine")
	fmt.Fprintln(&b, "go run ./bench/cmd/ramcompare -mode marisa_ranges -ecosystem npm")
	fmt.Fprintln(&b, "```")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "CI: `.github/workflows/ram-compare.yml` runs weekly and on-demand,"+
		" uploads this file and the JSON results as artifacts.")
	return []byte(b.String())
}

type shardRun struct {
	Ecosystem string     `json:"ecosystem"`
	ZipBytes  int64      `json:"zip_bytes"`
	Engine    modeResult `json:"engine"`
}

func renderMultiShardMarkdown(shards []shardRun, rangesAgg modeResult) []byte {
	sort.Slice(shards, func(i, j int) bool {
		return shards[i].Engine.HeapAllocMB > shards[j].Engine.HeapAllocMB
	})

	var b strings.Builder
	fmt.Fprintln(&b, "# RAM comparison — all OSV ecosystems, full catalog (auto-generated)")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "> The engine (`marisa_ranges`) per shard — full advisory coverage, every CVE —"+
		" and the realistic production footprint: every shard loaded into one Go"+
		" process. For the single-shard layout comparison see"+
		" [`bench/RAMCOMPARE.md`](RAMCOMPARE.md). Rationale in"+
		" [`docs/adr/0001-fst-engine.md`](../docs/adr/0001-fst-engine.md).")
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "_Go %s on %s/%s · generated %s_\n\n",
		rangesAgg.GoVersion, rangesAgg.OS, rangesAgg.Arch, rangesAgg.Timestamp)

	var heaviest shardRun
	for _, s := range shards {
		if s.Engine.HeapAllocMB > heaviest.Engine.HeapAllocMB {
			heaviest = s
		}
	}
	findShard := func(name string) (shardRun, bool) {
		for _, s := range shards {
			if strings.EqualFold(s.Ecosystem, name) {
				return s, true
			}
		}
		return shardRun{}, false
	}
	fmt.Fprintln(&b, "## Headline")
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "- **All %d OSV ecosystems loaded in one Go process**: **%.2f MB HeapAlloc**, %.2f MB HeapInuse, **%.2f MB serialized** (mmap-able). %d ranges total.\n",
		len(shards), rangesAgg.HeapAllocMB, rangesAgg.HeapInuseMB, rangesAgg.SerializedMB, rangesAgg.Entries)
	fmt.Fprintf(&b, "- **Heaviest shard**: `%s` — %d ranges, %.2f MB heap, %.2f MB serialized alone.\n",
		heaviest.Ecosystem, heaviest.Engine.Entries, heaviest.Engine.HeapAllocMB, heaviest.Engine.SerializedMB)
	fmt.Fprintf(&b, "- **Cost of every OTHER shard** beyond the heaviest: %.2f MB extra heap.\n",
		rangesAgg.HeapAllocMB-heaviest.Engine.HeapAllocMB)
	fmt.Fprintln(&b)

	fmt.Fprintln(&b, "## Top 3 ecosystems")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "| Ecosystem | Ranges | HeapAlloc | Serialized | Dataset |")
	fmt.Fprintln(&b, "|---|---:|---:|---:|---:|")
	for _, name := range []string{"npm", "PyPI", "Go"} {
		s, ok := findShard(name)
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "| `%s` | %d | %.2f MB | %.2f MB | %.1f MB |\n",
			s.Ecosystem, s.Engine.Entries, s.Engine.HeapAllocMB, s.Engine.SerializedMB,
			float64(s.ZipBytes)/(1<<20))
	}
	fmt.Fprintln(&b)

	fmt.Fprintln(&b, "## Per-shard cost (sorted by HeapAlloc desc)")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "| Shard | Ranges | HeapAlloc | Serialized | Dataset |")
	fmt.Fprintln(&b, "|---|---:|---:|---:|---:|")
	var totalHeap, totalSer float64
	totalDataset := int64(0)
	totalRanges := 0
	for _, s := range shards {
		totalHeap += s.Engine.HeapAllocMB
		totalSer += s.Engine.SerializedMB
		totalDataset += s.ZipBytes
		totalRanges += s.Engine.Entries
		fmt.Fprintf(&b, "| `%s` | %d | %.2f MB | %.2f MB | %.1f MB |\n",
			s.Ecosystem, s.Engine.Entries, s.Engine.HeapAllocMB, s.Engine.SerializedMB,
			float64(s.ZipBytes)/(1<<20))
	}
	fmt.Fprintf(&b, "| **TOTAL (sum of per-shard)** | **%d** | **%.2f MB** | **%.2f MB** | **%.1f MB** |\n",
		totalRanges, totalHeap, totalSer, float64(totalDataset)/(1<<20))
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "_Loading every shard in **one** process is cheaper than the per-shard sum above: **%.2f MB HeapAlloc** for all %d shards together (`marisa_ranges_aggregate`)._\n",
		rangesAgg.HeapAllocMB, len(shards))

	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "## Reproduce")
	fmt.Fprintln(&b, "```bash")
	fmt.Fprintln(&b, "mise run ram-compare-all              # download every shard, measure the engine, then aggregate")
	fmt.Fprintln(&b, "```")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "First run downloads every OSV ecosystem zip (1-2 GB total) into `$BENCH_CACHE`. Subsequent runs reuse the cache.")
	return []byte(b.String())
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "ramcompare: "+format+"\n", args...)
	os.Exit(1)
}

// encodePkgIndex is internal/fst's fst.bin encoder: the trie, padded to 8
// bytes, then the end of each row, packed per block of 64 rows.
func encodePkgIndex(t *marisa.Trie, ends []uint64) []byte {
	const block = 64
	out := make([]byte, 8)
	out, err := t.AppendBinary(out)
	if err != nil {
		die("marisa encode: %v", err)
	}
	binary.LittleEndian.PutUint64(out, uint64(len(out)-8))
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	var width uint
	anchors := make([]uint64, 0, len(ends)/block+1)
	for i, e := range ends {
		if i%block == 0 {
			a := uint64(0)
			if i > 0 {
				a = ends[i-1]
			}
			anchors = append(anchors, a)
		}
		width = max(width, uint(bits.Len64(e-anchors[len(anchors)-1])))
	}
	out = binary.LittleEndian.AppendUint64(out, uint64(len(ends)))
	out = binary.LittleEndian.AppendUint64(out, uint64(width))
	for _, a := range anchors {
		out = binary.LittleEndian.AppendUint64(out, a)
	}
	words := make([]uint64, (len(ends)*int(width)+63)/64+1)
	for i, e := range ends {
		x := e - anchors[i/block]
		p := uint(i) * width
		words[p>>6] |= x << (p & 63)
		if p&63+width > 64 {
			words[p>>6+1] |= x >> (64 - p&63)
		}
	}
	for _, w := range words {
		out = binary.LittleEndian.AppendUint64(out, w)
	}
	return out
}

// buildVellum is the index fst.bin held before ADR-0023: a vellum FST from
// each name, in byte order, to its row packed as offset<<24 | length.
func buildVellum(pkgs []string, ends []uint64) ([]byte, *vellum.FST) {
	var buf bytes.Buffer
	b, err := vellum.New(&buf, nil)
	if err != nil {
		die("vellum new: %v", err)
	}
	prev := uint64(0)
	for i, p := range pkgs {
		if err := b.Insert([]byte(p), prev<<24|(ends[i]-prev)&0xFFFFFF); err != nil {
			die("vellum insert: %v", err)
		}
		prev = ends[i]
	}
	if err := b.Close(); err != nil {
		die("vellum close: %v", err)
	}
	f, err := vellum.Load(buf.Bytes())
	if err != nil {
		die("vellum load: %v", err)
	}
	return buf.Bytes(), f
}
