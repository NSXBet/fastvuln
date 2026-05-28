// Command ramcompare measures the in-memory cost of several deterministic and
// probabilistic in-memory structures over an OSV ecosystem dump.
//
// Use it to compare: bloom filter, sorted []string, blob+offsets, vellum FST,
// front-coded dictionary, MPHF+fingerprint, and the full map[string]struct{}.
//
// Each mode is measured in isolation (one process per mode) so GC effects from
// build-time scratch data cannot contaminate the steady-state heap reading.
//
//	go run ./bench/cmd/ramcompare -mode list                       # available modes
//	go run ./bench/cmd/ramcompare -mode all -ecosystem npm         # run every mode
//	go run ./bench/cmd/ramcompare -mode fst -ecosystem npm         # single mode
//	BENCH_CACHE=/tmp/osvcache go run ./bench/cmd/ramcompare ...    # cache dir
//
// Output: one JSON object per mode on stdout, plus a final markdown table when
// -markdown is set. Suitable for `make ram-compare` and CI artifact upload.
package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/bits-and-blooms/bloom/v3"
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
	Entries          int     `json:"entries"`
	HeapAllocMB      float64 `json:"heap_alloc_mb"`
	HeapInuseMB      float64 `json:"heap_inuse_mb"`
	SerializedMB     float64 `json:"serialized_mb,omitempty"`
	Deterministic    bool    `json:"deterministic"`
	BuildMillis      int64   `json:"build_ms"`
	BytesPerEntry    float64 `json:"bytes_per_entry,omitempty"`
	Notes            string  `json:"notes,omitempty"`
	GoVersion        string  `json:"go_version"`
	OS               string  `json:"os"`
	Arch             string  `json:"arch"`
	DatasetSizeBytes int64   `json:"dataset_size_bytes"`
	Timestamp        string  `json:"timestamp"`
}

var allModes = []string{"baseline", "map_set", "slice_str", "blob_offsets", "fst", "front_coded", "bloom_pkg", "rawjson"}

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

	var results []modeResult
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

func runSingleMode(mode, eco, dir string, totalBytes int64) {
	t0 := time.Now()

	// Anchors held to end-of-main.
	var (
		pkgSet      map[string]struct{}
		pkgSlice    []string
		blob        []byte
		offsets     []uint32
		fcBody      []byte
		fcAnchors   []uint32
		bf          *bloom.BloomFilter
		fstBytes    []byte
		fst         *vellum.FST
		rawJSONBuf  [][]byte
		entries     int
	)

	deterministic := true
	notes := ""

	if mode != "baseline" && mode != "rawjson" && mode != "bloom_pkg" {
		// Modes that operate on the sorted unique pkg-name set.
		pkgSlice = uniqueSortedPackages(dir, eco)
		entries = len(pkgSlice)
	}

	switch mode {
	case "baseline":
		notes = "go runtime overhead with dataset on disk but nothing loaded"
	case "rawjson":
		rawJSONBuf = loadAllRaw(dir)
		entries = len(rawJSONBuf)
		notes = "every record body in []byte (worst case)"
	case "bloom_pkg":
		pkgs := uniqueSortedPackages(dir, eco)
		entries = len(pkgs)
		bf = bloom.NewWithEstimates(uint(entries), 0.001)
		for _, p := range pkgs {
			bf.AddString(p)
		}
		deterministic = false
		notes = "FPR=0.001"
		pkgs = nil
	case "map_set":
		pkgSet = make(map[string]struct{}, len(pkgSlice))
		for _, p := range pkgSlice {
			pkgSet[p] = struct{}{}
		}
		pkgSlice = nil
	case "slice_str":
		// keep pkgSlice live as-is
	case "blob_offsets":
		var buf bytes.Buffer
		offsets = make([]uint32, 0, len(pkgSlice)+1)
		for _, p := range pkgSlice {
			offsets = append(offsets, uint32(buf.Len()))
			buf.WriteString(p)
		}
		offsets = append(offsets, uint32(buf.Len()))
		blob = buf.Bytes()
		pkgSlice = nil
		notes = "binary search over offsets"
	case "front_coded":
		fcBody, fcAnchors = buildFrontCoded(pkgSlice, 8)
		pkgSlice = nil
		notes = "bucket=8 prefix sharing"
	case "fst":
		var buf bytes.Buffer
		b, err := vellum.New(&buf, nil)
		if err != nil {
			die("vellum new: %v", err)
		}
		for i, p := range pkgSlice {
			if err := b.Insert([]byte(p), uint64(i)); err != nil {
				die("vellum insert: %v", err)
			}
		}
		if err := b.Close(); err != nil {
			die("vellum close: %v", err)
		}
		fstBytes = buf.Bytes()
		f, err := vellum.Load(fstBytes)
		if err != nil {
			die("vellum load: %v", err)
		}
		fst = f
		pkgSlice = nil
		notes = "github.com/blevesearch/vellum"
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
	case "blob_offsets":
		serialized = len(blob) + 4*len(offsets)
	case "front_coded":
		serialized = len(fcBody) + 4*len(fcAnchors)
	case "fst":
		serialized = len(fstBytes)
	case "bloom_pkg":
		if bf != nil {
			serialized = int(bf.Cap()) / 8
		}
	}

	r := modeResult{
		Mode:             mode,
		Ecosystem:        eco,
		Entries:          entries,
		HeapAllocMB:      float64(m.HeapAlloc) / (1 << 20),
		HeapInuseMB:      float64(m.HeapInuse) / (1 << 20),
		SerializedMB:     float64(serialized) / (1 << 20),
		Deterministic:    deterministic,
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

	// Keep anchors alive across measurement.
	runtime.KeepAlive(pkgSet)
	runtime.KeepAlive(pkgSlice)
	runtime.KeepAlive(blob)
	runtime.KeepAlive(offsets)
	runtime.KeepAlive(fcBody)
	runtime.KeepAlive(fcAnchors)
	runtime.KeepAlive(bf)
	runtime.KeepAlive(fstBytes)
	runtime.KeepAlive(fst)
	runtime.KeepAlive(rawJSONBuf)
}

func uniqueSortedPackages(dir, eco string) []string {
	set := make(map[string]struct{})
	walk(dir, func(b []byte) {
		var r osvRecord
		if json.Unmarshal(b, &r) != nil {
			return
		}
		for _, a := range r.Affected {
			if a.Package.Ecosystem == eco || (eco == "" && a.Package.Ecosystem != "") {
				set[a.Package.Name] = struct{}{}
			}
		}
	})
	out := make([]string, 0, len(set))
	for k := range set {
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

// buildFrontCoded returns a sorted dictionary in bucket-front-coded form.
// Every `bucket`-th key is stored verbatim (anchor). Keys between anchors are
// encoded as (sharedLen:varint, suffixLen:varint, suffix). The anchors slice
// holds the byte offsets of each anchor into body, enabling O(log) bucket
// lookup followed by a linear scan of up to bucket-1 successors.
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
		// Already extracted.
		total = dirSize(dir)
		return dir, total, nil
	}
	if err = os.MkdirAll(filepath.Join(cache, eco), 0o755); err != nil {
		return "", 0, err
	}
	zipPath := filepath.Join(cache, eco, "all.zip")
	if _, err = os.Stat(zipPath); err != nil {
		url := fmt.Sprintf("%s/%s/all.zip", osvBaseURL, eco)
		fmt.Fprintf(os.Stderr, "downloading %s ...\n", url)
		if err = download(url, zipPath); err != nil {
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
	filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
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
	var b strings.Builder
	fmt.Fprintf(&b, "# RAM comparison — OSV `%s` shard (auto-generated)\n\n", eco)
	fmt.Fprintln(&b, "> Regenerated by `make ram-compare`. For the design rationale and"+
		" recommended layered architecture see [`bench/DESIGN.md`](DESIGN.md).")
	fmt.Fprintln(&b)
	if len(results) > 0 {
		r := results[0]
		fmt.Fprintf(&b, "_Go %s on %s/%s · dataset %d bytes uncompressed · generated %s_\n\n",
			r.GoVersion, r.OS, r.Arch, r.DatasetSizeBytes, r.Timestamp)
	}
	fmt.Fprintln(&b, "| Mode | Entries | HeapAlloc | HeapInuse | Serialized | Bytes/entry | Build (ms) | Deterministic? | Notes |")
	fmt.Fprintln(&b, "|---|---:|---:|---:|---:|---:|---:|:-:|---|")
	for _, r := range results {
		det := "yes"
		if !r.Deterministic {
			det = "no"
		}
		ser := "—"
		if r.SerializedMB > 0 {
			ser = fmt.Sprintf("%.2f MB", r.SerializedMB)
		}
		bpe := "—"
		if r.BytesPerEntry > 0 {
			bpe = fmt.Sprintf("%.1f", r.BytesPerEntry)
		}
		fmt.Fprintf(&b, "| `%s` | %d | %.2f MB | %.2f MB | %s | %s | %d | %s | %s |\n",
			r.Mode, r.Entries, r.HeapAllocMB, r.HeapInuseMB, ser, bpe, r.BuildMillis, det, r.Notes)
	}
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "## Reproduce")
	fmt.Fprintln(&b, "```bash")
	fmt.Fprintln(&b, "make ram-compare                          # all modes, npm shard")
	fmt.Fprintln(&b, "RAMCOMPARE_ECO=PyPI make ram-compare      # different shard")
	fmt.Fprintln(&b, "go run ./bench/cmd/ramcompare -mode fst   # single mode")
	fmt.Fprintln(&b, "```")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "CI: `.github/workflows/ram-compare.yml` runs weekly and on-demand,"+
		" uploads this file and the JSON results as artifacts.")
	return []byte(b.String())
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "ramcompare: "+format+"\n", args...)
	os.Exit(1)
}
