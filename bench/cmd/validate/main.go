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
//	  4. no false positives — random (non-advisory package, random version)
//	     pairs must return false.
//	  5. determinism — the same query returns the same answer twice.
//
// Exit code is non-zero if any hard guarantee is violated (FN>0, recall miss>0,
// FP>0, or observed FPR over budget), so it doubles as a CI gate.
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
	fpSamples := flag.Int("fst-negative-samples", 200_000, "random (pkg,version) pairs for the FST false-positive check")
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
	names, enumerated, advisories, err := groundTruth(zipBytes, *eco)
	if err != nil {
		die("parse zip: %v", err)
	}
	fmt.Fprintf(os.Stderr, "ground truth: %d advisories, %d distinct names, %d enumerated (pkg,version) pairs\n",
		advisories, len(names), len(enumerated))

	// ---- build BOTH engines via their real code paths ----
	bloom := buildBloomRoundTrip(ctx, *eco, zipBytes, *fprTarget)
	engine, closeEngine := buildFSTRoundTrip(ctx, *eco, zipBytes)
	defer closeEngine()

	rep := &report{
		Ecosystem:  *eco,
		Advisories: advisories,
		Names:      len(names),
		Enumerated: len(enumerated),
		FPRTarget:  *fprTarget,
	}

	// ---- CHECK 1: bloom zero false negatives over every real name ----
	for name := range names {
		got, err := bloom.MayContain(*eco, name)
		if err != nil || !got {
			rep.BloomFalseNegatives++
			rep.sample(&rep.BloomFNSamples, name)
		}
	}

	// ---- CHECK 2: bloom false-positive rate on non-members ----
	rng := rand.New(rand.NewSource(0xFA57))
	hits := 0
	for i := 0; i < *fprSamples; i++ {
		k := nonMember(rng, names)
		if got, _ := bloom.MayContain(*eco, k); got {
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

	// ---- CHECK 4: FST no false positives on random non-advisory packages ----
	for i := 0; i < *fpSamples; i++ {
		pkg := nonMember(rng, names)
		ver := fmt.Sprintf("%d.%d.%d", rng.Intn(50), rng.Intn(50), rng.Intn(50))
		if engine.IsKnownVulnerable(*eco, pkg, ver) {
			rep.FSTFalsePositives++
			rep.sample(&rep.FSTFPSamples, pkg+"@"+ver)
		}
	}
	rep.FSTNegativeSamples = *fpSamples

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

// groundTruth parses every record in the zip into the set of affected package
// names (bloom ground truth) and the list of explicitly-enumerated affected
// (pkg, version) pairs (FST exact-recall ground truth).
func groundTruth(zipBytes []byte, shard string) (names map[string]struct{}, enumerated []pkgVer, advisories int, err error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, nil, 0, err
	}
	names = make(map[string]struct{})
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, nil, 0, err
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, nil, 0, err
		}
		var rec fst.OSVRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			continue // skip unparseable records, same as the builders
		}
		advisories++
		for _, a := range rec.Affected {
			if a.Package.Ecosystem != shard || a.Package.Name == "" {
				continue
			}
			names[a.Package.Name] = struct{}{}
			for _, v := range a.Versions {
				if v != "" {
					enumerated = append(enumerated, pkgVer{a.Package.Name, v})
				}
			}
		}
	}
	return names, enumerated, advisories, nil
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
	fmt.Fprintf(&b, "| fst | no false positives | %s | %d / %d random non-advisory queries flagged |\n",
		pass(r.FSTFalsePositives == 0), r.FSTFalsePositives, r.FSTNegativeSamples)
	fmt.Fprintf(&b, "| fst | determinism | %s | %d / %d repeated queries disagreed |\n",
		pass(r.DeterminismMismatches == 0), r.DeterminismMismatches, r.DeterminismChecked)
	fmt.Fprintln(&b)

	if len(r.BloomFNSamples) > 0 {
		fmt.Fprintf(&b, "Bloom FN samples: `%s`\n\n", strings.Join(r.BloomFNSamples, "`, `"))
	}
	if len(r.FSTMissSamples) > 0 {
		fmt.Fprintf(&b, "FST recall-miss samples: `%s`\n\n", strings.Join(r.FSTMissSamples, "`, `"))
	}
	if len(r.FSTFPSamples) > 0 {
		fmt.Fprintf(&b, "FST false-positive samples: `%s`\n\n", strings.Join(r.FSTFPSamples, "`, `"))
	}

	fmt.Fprintf(&b, "**Overall: %s** · ran in %s.\n", pass(r.allPass()), r.Elapsed)
	return b.String()
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "validate: "+format+"\n", args...)
	os.Exit(1)
}
