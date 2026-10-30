// Command validate empirically proves the FST engine actually works, against
// the real OSV corpus for an ecosystem — not synthetic fixtures.
//
// It fetches <ecosystem>/all.zip once, derives ground truth straight from the
// OSV records, builds the engine through its real code path (including the
// serialize → deserialize round-trip the shipped artifact uses), then checks:
//
//  1. exact recall — every explicitly-enumerated affected version (OSV
//     `affected[].versions`, indexed as point ranges) must return
//     IsKnownVulnerable=true. Exact ground truth, comparator-independent.
//  2. safe-version exclusion (NEGATIVE) — for a package whose entire
//     aggregated range set is exactly one `[introduced, fixed)` range, the
//     `fixed` version itself must return false. The canonical "I upgraded to
//     the published fix, am I clear?" query.
//  3. differential oracle (NEGATIVE-heavy) — a naive per-package list of the
//     same ranges, evaluated with the engine's own RangeContains, must agree
//     with the engine across a boundary-rich query set dominated by
//     out-of-range (safe) versions. Catches any storage/retrieval defect.
//  4. no false positives on unknown packages — random (non-advisory package,
//     random version) pairs must return false.
//  5. determinism — the same query returns the same answer twice.
//
// Negative checks use only version strings ParseVersion accepts on a supported
// shard (see fst.SupportedShard), so a `false` can only come from correct range
// exclusion, not the ParseVersion-fail short-circuit. Ground truth is extracted
// with fst.ExtractRangesFromRecord — the exact function the builder uses.
//
// Exit code is non-zero if any guarantee is violated, so it doubles as a CI gate.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/osvfetch"
)

type pkgVer struct{ pkg, ver string }

func main() {
	eco := flag.String("ecosystem", "npm", "OSV ecosystem to validate")
	baseURL := flag.String("base-url", "", "OSV base URL (empty = public)")
	fpSamples := flag.Int("negative-samples", 200_000, "random (pkg,version) pairs for the unknown-package false-positive check")
	diffPkgs := flag.Int("diff-packages", 30_000, "packages sampled for the differential oracle")
	diffProbes := flag.Int("diff-probes", 16, "cross-package probe versions per sampled package")
	mdPath := flag.String("markdown", "", "write the markdown report here (also printed to stdout)")
	flag.Parse()

	ctx := context.Background()
	started := time.Now()

	// ---- fetch the real OSV dump once ----
	fmt.Fprintf(os.Stderr, "fetching %s/all.zip ...\n", *eco)
	fetcher := &osvfetch.HTTPFetcher{BaseURL: *baseURL}
	zipBytes, err := fetcher.FetchAllZip(ctx, *eco)
	if err != nil {
		die("fetch zip: %v", err)
	}
	fmt.Fprintf(os.Stderr, "fetched %.1f MiB\n", float64(len(zipBytes))/(1<<20))

	// ---- ground truth: aggregated ranges per package, via the exact function
	// the builder uses, so the oracle's range set equals the index's. ----
	byPkg, advisories, err := groundTruth(zipBytes, *eco)
	if err != nil {
		die("parse zip: %v", err)
	}
	names := make(map[string]struct{}, len(byPkg))
	for pkg := range byPkg {
		names[pkg] = struct{}{}
	}

	// Enumerated affected versions (KindPoint rows) for recall; parseable
	// boundary versions for the differential oracle's cross-package probes.
	var enumerated []pkgVer
	probeSet := map[string]struct{}{}
	for pkg, rs := range byPkg {
		for _, r := range rs {
			if r.Kind == fst.KindPoint && r.Intro != "" {
				enumerated = append(enumerated, pkgVer{pkg, r.Intro})
			}
			for _, v := range [2]string{r.Intro, r.Fixed} {
				if v == "" || v == "0" {
					continue
				}
				if _, ok := fst.ParseVersion(*eco, v); ok {
					probeSet[v] = struct{}{}
				}
			}
		}
	}
	probePool := sortedKeys(probeSet)
	fmt.Fprintf(os.Stderr, "ground truth: %d advisories, %d ranges over %d pkgs, %d enumerated versions, %d distinct probe versions\n",
		advisories, countRanges(byPkg), len(byPkg), len(enumerated), len(probePool))

	engine, closeEngine := buildFSTRoundTrip(ctx, *eco, zipBytes)
	defer closeEngine()

	rep := &report{Ecosystem: *eco, Advisories: advisories, Pkgs: len(byPkg), Enumerated: len(enumerated)}
	rng := rand.New(rand.NewSource(0xFA57))

	// ---- CHECK 1: exact recall over every enumerated affected version ----
	for _, pv := range enumerated {
		if !engine.IsKnownVulnerable(*eco, pv.pkg, pv.ver) {
			rep.RecallMisses++
			rep.sample(&rep.MissSamples, pv.pkg+"@"+pv.ver)
		}
	}

	// ---- CHECK 2 (NEGATIVE): safe-version exclusion ----
	// A package whose ENTIRE aggregated range set is exactly one
	// [introduced, fixed) range: the fixed version is the first safe version and
	// nothing else re-covers it, so it must be reported NOT vulnerable.
	for pkg, rs := range byPkg {
		if len(rs) != 1 {
			continue
		}
		r := rs[0]
		if r.Kind != fst.KindFixedExclusive || r.Fixed == "" || r.Intro == "" || r.Fixed == r.Intro {
			continue
		}
		if _, ok := fst.ParseVersion(*eco, r.Fixed); !ok {
			continue // skip unparseable fixed; a false here would be a parse artifact, not range logic
		}
		rep.SafeVersionChecked++
		if engine.IsKnownVulnerable(*eco, pkg, r.Fixed) {
			rep.SafeVersionViolations++
			rep.sample(&rep.SafeVersionSamples, pkg+"@"+r.Fixed)
		}
	}

	// ---- CHECK 3 (NEGATIVE-heavy): differential oracle ----
	naive := func(pkg, v string) bool {
		qv, ok := fst.ParseVersion(*eco, v)
		if !ok {
			return false
		}
		for _, r := range byPkg[pkg] {
			if fst.RangeContains(*eco, qv, r.Intro, r.Fixed, r.Kind) {
				return true
			}
		}
		return false
	}
	pkgs := sortedKeys(byPkg)
	rng.Shuffle(len(pkgs), func(i, j int) { pkgs[i], pkgs[j] = pkgs[j], pkgs[i] })
	if *diffPkgs < len(pkgs) {
		pkgs = pkgs[:*diffPkgs]
	}
	for _, pkg := range pkgs {
		queries := ownBoundaryVersions(*eco, byPkg[pkg])
		for i := 0; i < *diffProbes && len(probePool) > 0; i++ {
			queries = append(queries, probePool[rng.Intn(len(probePool))])
		}
		for _, v := range queries {
			eng := engine.IsKnownVulnerable(*eco, pkg, v)
			ora := naive(pkg, v)
			rep.DiffTotal++
			if !ora {
				rep.DiffNegatives++
			}
			if eng != ora {
				rep.DiffMismatches++
				rep.sample(&rep.DiffSamples, fmt.Sprintf("%s@%s engine=%v oracle=%v", pkg, v, eng, ora))
			}
		}
	}

	// ---- CHECK 4: no false positives on unknown (non-advisory) packages ----
	for i := 0; i < *fpSamples; i++ {
		pkg := nonMember(rng, names)
		ver := fmt.Sprintf("%d.%d.%d", rng.Intn(50), rng.Intn(50), rng.Intn(50))
		if engine.IsKnownVulnerable(*eco, pkg, ver) {
			rep.FalsePositives++
			rep.sample(&rep.FPSamples, pkg+"@"+ver)
		}
	}
	rep.NegativeSamples = *fpSamples

	// ---- CHECK 5: determinism over a sample of enumerated pairs ----
	rep.DeterminismChecked = min(len(enumerated), 50_000)
	for i := 0; i < rep.DeterminismChecked; i++ {
		pv := enumerated[i]
		first := engine.IsKnownVulnerable(*eco, pv.pkg, pv.ver)
		second := engine.IsKnownVulnerable(*eco, pv.pkg, pv.ver)
		if first != second {
			rep.DeterminismMismatches++
		}
	}

	rep.Elapsed = time.Since(started).Round(time.Millisecond)
	md := rep.markdown()
	fmt.Print(md)
	if *mdPath != "" {
		if err := os.WriteFile(*mdPath, []byte(md), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write markdown: %v\n", err)
		}
	}

	if !rep.allPass() {
		os.Exit(1)
	}
}

// groundTruth parses every record into the per-package aggregated ranges, via
// fst.ExtractRangesFromRecord — the exact function the FST builder uses,
// including sub-ecosystem matching.
func groundTruth(zipBytes []byte, shard string) (byPkg map[string][]fst.ExtractedRange, advisories int, err error) {
	zr, zerr := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if zerr != nil {
		return nil, 0, zerr
	}
	byPkg = make(map[string][]fst.ExtractedRange)
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		rc, oerr := f.Open()
		if oerr != nil {
			return nil, 0, oerr
		}
		data, rerr := io.ReadAll(rc)
		rc.Close()
		if rerr != nil {
			return nil, 0, rerr
		}
		var rec fst.OSVRecord
		if json.Unmarshal(data, &rec) != nil {
			continue // skip unparseable records, same as the builder
		}
		advisories++
		for _, r := range fst.ExtractRangesFromRecord(shard, &rec) {
			byPkg[r.Pkg] = append(byPkg[r.Pkg], r)
		}
	}
	return byPkg, advisories, nil
}

// ownBoundaryVersions returns the parseable introduced/fixed boundary version
// strings for a package's ranges — a mix of in-range and out-of-range points.
func ownBoundaryVersions(shard string, rs []fst.ExtractedRange) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(rs)*2)
	for _, r := range rs {
		for _, v := range [2]string{r.Intro, r.Fixed} {
			if v == "" || v == "0" {
				continue
			}
			if _, dup := seen[v]; dup {
				continue
			}
			if _, ok := fst.ParseVersion(shard, v); ok {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		}
	}
	return out
}

// buildFSTRoundTrip builds the FST shard, packs it into a bundle on disk, and
// loads it back through the consumer Open/FileBundleSource path.
func buildFSTRoundTrip(ctx context.Context, eco string, zipBytes []byte) (*fst.Engine, func()) {
	res, err := fst.BuildShardFromZip(eco, zipBytes)
	if err != nil {
		die("build fst: %v", err)
	}
	tmp, err := os.CreateTemp("", "validate-fst-*.tar.gz")
	if err != nil {
		die("temp bundle: %v", err)
	}
	manifest := &fst.Manifest{BuiltAt: time.Now(), Cursor: time.Now(), Shards: []string{eco}}
	if err := fst.PackBundleFromResults(tmp, manifest, []*fst.BuildShardResult{res}); err != nil {
		die("pack bundle: %v", err)
	}
	tmp.Close()
	engine, err := fst.Open(ctx, fst.Config{Shards: []string{eco}, RefreshInterval: time.Hour}, &fst.FileBundleSource{Path: tmp.Name()})
	if err != nil {
		die("open fst: %v", err)
	}
	return engine, func() { engine.Close(); os.Remove(tmp.Name()) }
}

// nonMember returns a random string guaranteed not to be an indexed package name.
func nonMember(rng *rand.Rand, names map[string]struct{}) string {
	for {
		k := fmt.Sprintf("fastvuln-probe-%d-%d", rng.Int63(), rng.Int63())
		if _, ok := names[k]; !ok {
			return k
		}
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func countRanges(byPkg map[string][]fst.ExtractedRange) int {
	n := 0
	for _, rs := range byPkg {
		n += len(rs)
	}
	return n
}

type report struct {
	Ecosystem  string
	Advisories int
	Pkgs       int
	Enumerated int
	Elapsed    time.Duration

	RecallMisses int
	MissSamples  []string

	SafeVersionChecked    int
	SafeVersionViolations int
	SafeVersionSamples    []string

	DiffTotal      int
	DiffNegatives  int
	DiffMismatches int
	DiffSamples    []string

	NegativeSamples int
	FalsePositives  int
	FPSamples       []string

	DeterminismChecked    int
	DeterminismMismatches int
}

func (r *report) sample(dst *[]string, s string) {
	if len(*dst) < 5 {
		*dst = append(*dst, s)
	}
}

func (r *report) allPass() bool {
	return r.RecallMisses == 0 &&
		r.SafeVersionViolations == 0 &&
		r.DiffMismatches == 0 &&
		r.FalsePositives == 0 &&
		r.DeterminismMismatches == 0
}

func pass(ok bool) string {
	if ok {
		return "✅ PASS"
	}
	return "❌ FAIL"
}

func (r *report) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "## fastvuln — FST engine validation (`%s`)\n\n", r.Ecosystem)
	fmt.Fprintf(&b, "Ground truth from %d advisories: %d packages, %d enumerated (package, version) pairs. Built the engine through its real code path (including serialize → deserialize) and queried.\n\n",
		r.Advisories, r.Pkgs, r.Enumerated)

	fmt.Fprintln(&b, "| Check | Result | Detail |")
	fmt.Fprintln(&b, "|---|---|---|")
	fmt.Fprintf(&b, "| exact recall (affected versions → vulnerable) | %s | %d / %d enumerated versions missed |\n",
		pass(r.RecallMisses == 0), r.RecallMisses, r.Enumerated)
	fmt.Fprintf(&b, "| safe-version exclusion (published `fixed` → not vulnerable) | %s | %d / %d single-range fixed versions wrongly flagged |\n",
		pass(r.SafeVersionViolations == 0), r.SafeVersionViolations, r.SafeVersionChecked)
	fmt.Fprintf(&b, "| differential vs independent oracle | %s | %d / %d queries disagreed (%d were safe/out-of-range) |\n",
		pass(r.DiffMismatches == 0), r.DiffMismatches, r.DiffTotal, r.DiffNegatives)
	fmt.Fprintf(&b, "| no false positives (unknown packages) | %s | %d / %d random non-advisory queries flagged |\n",
		pass(r.FalsePositives == 0), r.FalsePositives, r.NegativeSamples)
	fmt.Fprintf(&b, "| determinism | %s | %d / %d repeated queries disagreed |\n",
		pass(r.DeterminismMismatches == 0), r.DeterminismMismatches, r.DeterminismChecked)
	fmt.Fprintln(&b)

	for label, samples := range map[string][]string{
		"recall-miss":    r.MissSamples,
		"safe-version":   r.SafeVersionSamples,
		"differential":   r.DiffSamples,
		"false-positive": r.FPSamples,
	} {
		if len(samples) > 0 {
			fmt.Fprintf(&b, "%s samples: `%s`\n\n", label, strings.Join(samples, "`, `"))
		}
	}

	fmt.Fprintf(&b, "**Overall: %s** · ran in %s.\n", pass(r.allPass()), r.Elapsed)
	return b.String()
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "validate: "+format+"\n", args...)
	os.Exit(1)
}
