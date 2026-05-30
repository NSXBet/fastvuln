// Command validate empirically proves that both lookup engines actually work,
// against the real OSV corpus for an ecosystem — not synthetic fixtures.
//
// It fetches <ecosystem>/all.zip once, derives ground truth straight from the
// OSV records, builds BOTH engines through their real code paths (including the
// serialize → deserialize round-trip the shipped artifacts use), then checks:
//
//	BLOOM (probabilistic, name-only)
//	  1. zero false negatives — every package name that appears in any advisory
//	     must return MayContain=true. This is the engine's core guarantee.
//	  2. false-positive rate — query millions of names that are NOT in the set;
//	     the observed hit rate must be at/under the configured target.
//
//	FST (deterministic, range-aware)
//	  3. exact recall — every explicitly-enumerated affected version (OSV
//	     `affected[].versions`, indexed as point ranges) must return
//	     IsKnownVulnerable=true. Exact ground truth, comparator-independent.
//	  4. safe-version exclusion (NEGATIVE) — for a package whose entire
//	     aggregated range set is exactly one `[introduced, fixed)` range, the
//	     `fixed` version itself must return false. The canonical "I upgraded to
//	     the published fix, am I clear?" query. Comparator-independent ground
//	     truth (relies only on `v < v` being false).
//	  5. differential oracle (NEGATIVE-heavy) — a naive per-package list of the
//	     same ranges, evaluated with the engine's own RangeContains, must agree
//	     with the engine across a boundary-rich query set dominated by
//	     out-of-range (safe) versions. Catches any storage/retrieval defect.
//	  6. no false positives on unknown packages — random (non-advisory package,
//	     random version) pairs must return false.
//	  7. determinism — the same query returns the same answer twice.
//
// Soundness notes (verified against internal/fst): negative checks use only
// version strings that ParseVersion accepts on a supported shard (npm/Go/
// crates.io), so a `false` result can only come from correct range exclusion,
// not from the ParseVersion-fail short-circuit in IsKnownVulnerable. The FST
// ground truth is extracted with fst.ExtractRangesFromRecord — the exact
// function the builder uses — so the oracle's range set matches the index
// (including sub-ecosystem matching). Checks 5 shares the comparator with the
// engine, so it validates the storage layer, not RangeContains/ParseVersion
// themselves (those are covered by internal/fst/engine_property_test.go).
//
// Exit code is non-zero if any hard guarantee is violated, so it doubles as a
// CI gate.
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

	"github.com/NSXBet/fastvuln"
	"github.com/NSXBet/fastvuln/filter"
	"github.com/NSXBet/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/internal/pkg/osvhttp"
	"github.com/NSXBet/fastvuln/osvfetch"
)

// memFetcher serves a single in-memory all.zip so the real bloom build path
// (fastvuln.Build → osvhttp.Source) runs without a second download.
type memFetcher struct{ zip []byte }

func (m memFetcher) FetchAllZip(context.Context, string) ([]byte, error) { return m.zip, nil }
func (m memFetcher) FetchModified(context.Context, string) ([]byte, error) {
	return nil, fmt.Errorf("not needed")
}
func (m memFetcher) FetchRecord(context.Context, string, string) ([]byte, error) {
	return nil, fmt.Errorf("not needed")
}

type pkgVer struct{ pkg, ver string }

func main() {
	eco := flag.String("ecosystem", "npm", "OSV ecosystem to validate")
	baseURL := flag.String("base-url", "", "OSV base URL (empty = public)")
	fprTarget := flag.Float64("fpr", 0.001, "configured bloom false-positive target")
	fprSamples := flag.Int("fpr-samples", 2_000_000, "non-member queries for the FPR measurement")
	tolerance := flag.Float64("fpr-tolerance", 1.5, "observed FPR may be up to target × tolerance")
	fpSamples := flag.Int("fst-negative-samples", 200_000, "random (pkg,version) pairs for the unknown-package false-positive check")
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

	// ---- ground truth straight from the OSV records ----
	// bloomNames: affected package names (matches the bloom build's filter).
	// byPkg: aggregated ranges per package, via the exact function the FST
	// builder uses — so the oracle's range set equals the index's.
	bloomNames, byPkg, advisories, err := groundTruth(zipBytes, *eco)
	if err != nil {
		die("parse zip: %v", err)
	}

	// Derive the enumerated affected versions (KindPoint rows) for the recall
	// check, and a pool of parseable boundary versions for the differential
	// oracle's cross-package probes.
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
	fmt.Fprintf(os.Stderr, "ground truth: %d advisories, %d names, %d ranges over %d pkgs, %d enumerated versions, %d distinct probe versions\n",
		advisories, len(bloomNames), countRanges(byPkg), len(byPkg), len(enumerated), len(probePool))

	// ---- build BOTH engines via their real code paths ----
	bloom := buildBloomRoundTrip(ctx, *eco, zipBytes, *fprTarget)
	engine, closeEngine := buildFSTRoundTrip(ctx, *eco, zipBytes)
	defer closeEngine()

	rep := &report{Ecosystem: *eco, Advisories: advisories, Names: len(bloomNames), Enumerated: len(enumerated), FPRTarget: *fprTarget}
	rng := rand.New(rand.NewSource(0xFA57))

	// ---- CHECK 1: bloom zero false negatives over every real name ----
	for name := range bloomNames {
		if got, err := bloom.MayContain(*eco, name); err != nil || !got {
			rep.BloomFalseNegatives++
			rep.sample(&rep.BloomFNSamples, name)
		}
	}

	// ---- CHECK 2: bloom false-positive rate on non-members ----
	hits := 0
	for i := 0; i < *fprSamples; i++ {
		if got, _ := bloom.MayContain(*eco, nonMember(rng, bloomNames)); got {
			hits++
		}
	}
	rep.FPRSamples = *fprSamples
	rep.FPRObserved = float64(hits) / float64(*fprSamples)
	rep.FPRBudget = *fprTarget * *tolerance

	// ---- CHECK 3: FST exact recall over every enumerated affected version ----
	for _, pv := range enumerated {
		if !engine.IsKnownVulnerable(*eco, pv.pkg, pv.ver) {
			rep.FSTRecallMisses++
			rep.sample(&rep.FSTMissSamples, pv.pkg+"@"+pv.ver)
		}
	}

	// ---- CHECK 4 (NEGATIVE): safe-version exclusion ----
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

	// ---- CHECK 5 (NEGATIVE-heavy): differential oracle ----
	// Naive per-package model evaluated with the engine's own RangeContains must
	// agree with the engine for every parseable query. The query set per package
	// is its own boundary versions plus a sample of other packages' versions —
	// the latter are almost all out-of-range (safe), so this is dominated by
	// negative cases.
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

	// ---- CHECK 6: FST no false positives on unknown (non-advisory) packages ----
	for i := 0; i < *fpSamples; i++ {
		pkg := nonMember(rng, bloomNames)
		ver := fmt.Sprintf("%d.%d.%d", rng.Intn(50), rng.Intn(50), rng.Intn(50))
		if engine.IsKnownVulnerable(*eco, pkg, ver) {
			rep.FSTFalsePositives++
			rep.sample(&rep.FSTFPSamples, pkg+"@"+ver)
		}
	}
	rep.FSTNegativeSamples = *fpSamples

	// ---- CHECK 7: determinism over a sample of enumerated pairs ----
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

// groundTruth parses every record once: the set of affected package names (the
// bloom's filter, exact ecosystem match, matching the bloom build path) and the
// per-package aggregated ranges (via fst.ExtractRangesFromRecord — the exact
// function the FST builder uses, including sub-ecosystem matching).
func groundTruth(zipBytes []byte, shard string) (names map[string]struct{}, byPkg map[string][]fst.ExtractedRange, advisories int, err error) {
	zr, zerr := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if zerr != nil {
		return nil, nil, 0, zerr
	}
	names = make(map[string]struct{})
	byPkg = make(map[string][]fst.ExtractedRange)
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		rc, oerr := f.Open()
		if oerr != nil {
			return nil, nil, 0, oerr
		}
		data, rerr := io.ReadAll(rc)
		rc.Close()
		if rerr != nil {
			return nil, nil, 0, rerr
		}
		var rec fst.OSVRecord
		if json.Unmarshal(data, &rec) != nil {
			continue // skip unparseable records, same as the builders
		}
		advisories++
		for _, a := range rec.Affected {
			if a.Package.Ecosystem == shard && a.Package.Name != "" {
				names[a.Package.Name] = struct{}{}
			}
		}
		for _, r := range fst.ExtractRangesFromRecord(shard, &rec) {
			byPkg[r.Pkg] = append(byPkg[r.Pkg], r)
		}
	}
	return names, byPkg, advisories, nil
}

// ownBoundaryVersions returns the parseable introduced/fixed boundary version
// strings for a package's ranges — a mix of in-range (introduced) and
// out-of-range (the exclusive fixed boundary) points to probe.
func ownBoundaryVersions(shard string, rs []fst.ExtractedRange) []string {
	seen := map[string]struct{}{}
	var out []string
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

// buildBloomRoundTrip builds the bloom through the real fastvuln.Build pipeline,
// then serializes and reloads it so the snapshot format is exercised too.
func buildBloomRoundTrip(ctx context.Context, eco string, zipBytes []byte, fpr float64) *filter.Filter {
	src := &osvhttp.Source{Fetcher: memFetcher{zip: zipBytes}, Ecosystems: []string{eco}}
	f, err := fastvuln.Build(ctx, fastvuln.BuildConfig{Shards: []string{eco}, FalsePositiveRate: fpr}, src)
	if err != nil {
		die("build bloom: %v", err)
	}
	var buf bytes.Buffer
	if _, err := f.WriteTo(&buf); err != nil {
		die("bloom WriteTo: %v", err)
	}
	g, err := filter.ReadFrom(&buf)
	if err != nil {
		die("bloom ReadFrom: %v", err)
	}
	return g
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

// nonMember returns a random string guaranteed not to be in the name set.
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
	Names      int
	Enumerated int
	FPRTarget  float64
	Elapsed    time.Duration

	BloomFalseNegatives int
	BloomFNSamples      []string

	FPRSamples  int
	FPRObserved float64
	FPRBudget   float64

	FSTRecallMisses int
	FSTMissSamples  []string

	SafeVersionChecked    int
	SafeVersionViolations int
	SafeVersionSamples    []string

	DiffTotal      int
	DiffNegatives  int
	DiffMismatches int
	DiffSamples    []string

	FSTNegativeSamples int
	FSTFalsePositives  int
	FSTFPSamples       []string

	DeterminismChecked    int
	DeterminismMismatches int
}

func (r *report) sample(dst *[]string, s string) {
	if len(*dst) < 5 {
		*dst = append(*dst, s)
	}
}

func (r *report) allPass() bool {
	return r.BloomFalseNegatives == 0 &&
		r.FSTRecallMisses == 0 &&
		r.SafeVersionViolations == 0 &&
		r.DiffMismatches == 0 &&
		r.FSTFalsePositives == 0 &&
		r.DeterminismMismatches == 0 &&
		r.FPRObserved <= r.FPRBudget
}

func pass(ok bool) string {
	if ok {
		return "✅ PASS"
	}
	return "❌ FAIL"
}

func (r *report) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "## fastvuln — engine validation (`%s`)\n\n", r.Ecosystem)
	fmt.Fprintf(&b, "Ground truth from %d advisories: **%d** distinct affected package names, **%d** enumerated (package, version) pairs. Built both engines through their real code paths (including serialize → deserialize) and queried.\n\n",
		r.Advisories, r.Names, r.Enumerated)

	fmt.Fprintln(&b, "| Engine | Check | Result | Detail |")
	fmt.Fprintln(&b, "|---|---|---|---|")
	fmt.Fprintf(&b, "| bloom | zero false negatives | %s | %d / %d names missed |\n",
		pass(r.BloomFalseNegatives == 0), r.BloomFalseNegatives, r.Names)
	fmt.Fprintf(&b, "| bloom | false-positive rate | %s | observed %.5f over %d non-members (target %.4f, budget %.4f) |\n",
		pass(r.FPRObserved <= r.FPRBudget), r.FPRObserved, r.FPRSamples, r.FPRTarget, r.FPRBudget)
	fmt.Fprintf(&b, "| fst | exact recall (enumerated versions) | %s | %d / %d enumerated versions missed |\n",
		pass(r.FSTRecallMisses == 0), r.FSTRecallMisses, r.Enumerated)
	fmt.Fprintf(&b, "| fst | **safe-version exclusion** (negative) | %s | %d / %d single-range `fixed` versions wrongly flagged vulnerable |\n",
		pass(r.SafeVersionViolations == 0), r.SafeVersionViolations, r.SafeVersionChecked)
	fmt.Fprintf(&b, "| fst | **differential vs naive oracle** (negative-heavy) | %s | %d / %d queries disagreed (%d were safe/out-of-range) |\n",
		pass(r.DiffMismatches == 0), r.DiffMismatches, r.DiffTotal, r.DiffNegatives)
	fmt.Fprintf(&b, "| fst | no false positives (unknown pkgs) | %s | %d / %d random non-advisory queries flagged |\n",
		pass(r.FSTFalsePositives == 0), r.FSTFalsePositives, r.FSTNegativeSamples)
	fmt.Fprintf(&b, "| fst | determinism | %s | %d / %d repeated queries disagreed |\n",
		pass(r.DeterminismMismatches == 0), r.DeterminismMismatches, r.DeterminismChecked)
	fmt.Fprintln(&b)

	for label, samples := range map[string][]string{
		"Bloom FN":              r.BloomFNSamples,
		"FST recall-miss":       r.FSTMissSamples,
		"FST safe-version-fail": r.SafeVersionSamples,
		"FST differential":      r.DiffSamples,
		"FST false-positive":    r.FSTFPSamples,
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
