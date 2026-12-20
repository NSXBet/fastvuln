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
//  7. parity with api.osv.dev — a port of the API's own matching code
//     (osvport.go), run on the raw record events, must never say "affected"
//     where the engine says clean.
//  8. lookup completeness — Lookup names exactly the advisories whose ranges
//     cover the version (by the naive oracle), each with the kind, severity
//     and aliases derived from its record, on the full build and after the
//     delta round trip (secondary and compacted).
//  6. delta equivalence — a base built without a random slice of advisories,
//     with that slice re-added through ApplyDelta (kept in the secondary layer,
//     and compacted), returns the same Check verdict as the full build. This is
//     the path every published bundle goes through after its first delta run.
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
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/osvfetch"
)

type pkgVer struct{ pkg, ver string }

func main() {
	eco := flag.String("ecosystem", "npm", "OSV ecosystem to validate")
	baseURL := flag.String("base-url", "", "OSV base URL (empty = public)")
	fpSamples := flag.Int("negative-samples", 200_000, "random (pkg,version) pairs for the unknown-package false-positive check")
	diffPkgs := flag.Int("diff-packages", 30_000, "packages sampled for the differential oracle")
	diffProbes := flag.Int("diff-probes", 16, "cross-package probe versions per sampled package")
	deltaFrac := flag.Float64("delta-fraction", 0.05, "fraction of advisories held out of the base and re-added as a delta for the delta-equivalence check")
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
	byPkg, byAdv, raw, advisories, err := groundTruth(zipBytes, *eco)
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
	var diffQueries []pkgVer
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
			diffQueries = append(diffQueries, pkgVer{pkg, v})
			// A Composer branch is unknown by design, not for an unevaluable bound.
			branch := *eco == "Packagist" && fst.IsComposerBranch(v)
			if !branch && engine.Check(*eco, pkg, v) == fst.VerdictUnknown {
				rep.DiffUnknown++
			}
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

	// ---- CHECK 7: parity with api.osv.dev's matching algorithm ----
	// osvport.go ports the API's decision procedure and runs it on the raw
	// record events; every differential query must get the same answer. An
	// "unknown" from the engine is not compared (it is counted above). The
	// reverse direction (engine blocks, OSV wouldn't) is reported, not failed.
	for _, q := range diffQueries {
		verdict := engine.Check(*eco, q.pkg, q.ver)
		if verdict == fst.VerdictUnknown {
			continue
		}
		rep.ParityTotal++
		eng, api := verdict == fst.VerdictVulnerable, osvAffected(*eco, raw[q.pkg], q.ver)
		switch {
		case api && !eng:
			rep.ParityFN++
			rep.sample(&rep.ParityFNSamples, q.pkg+"@"+q.ver)
		case eng && !api:
			rep.ParityFP++
			rep.sample(&rep.ParityFPSamples, q.pkg+"@"+q.ver)
		}
	}

	// ---- CHECK 8: Lookup names exactly the covering advisories ----
	// The oracle scans every range of the package. Enumerated versions
	// (points) dominate PyPI, so they are compared by equality on a memoized
	// parse; intervals go through RangeContains. Answers are memoized per
	// query: the same queries run against three engines.
	parsed := map[string]fst.CanonicalVersion{}
	parse := func(s string) fst.CanonicalVersion {
		v, ok := parsed[s]
		if !ok {
			v, _ = fst.ParseVersion(*eco, s)
			parsed[s] = v
		}
		return v
	}
	oracle := map[pkgVer]map[string]fst.Match{}
	naiveMatches := func(pkg, v string) map[string]fst.Match {
		if out, ok := oracle[pkgVer{pkg, v}]; ok {
			return out
		}
		qv := parse(v)
		if qv == nil {
			return nil
		}
		out := map[string]fst.Match{}
		defer func() { oracle[pkgVer{pkg, v}] = out }()
		for _, r := range byPkg[pkg] {
			var contains bool
			if r.Kind == fst.KindPoint {
				pv := parse(r.Intro)
				contains = pv != nil && pv.Equal(qv)
			} else {
				contains = fst.RangeContains(*eco, qv, r.Intro, r.Fixed, r.Kind)
			}
			if contains {
				m := r.MetaOf()
				out[r.Adv] = fst.Match{ID: r.Adv, Kind: m.Kind, Severity: m.Severity, Aliases: m.Aliases}
			}
		}
		return out
	}
	lookupQueries := append([]pkgVer(nil), diffQueries...)
	lookupQueries = append(lookupQueries, enumerated[:min(len(enumerated), 50_000)]...)
	checkLookup := func(label string, e *fst.Engine) {
		for _, q := range lookupQueries {
			verdict, got := e.Lookup(*eco, q.pkg, q.ver)
			if verdict == fst.VerdictUnknown {
				continue
			}
			rep.LookupTotal++
			want := naiveMatches(q.pkg, q.ver)
			ok := len(got) == len(want) && (verdict == fst.VerdictVulnerable) == (len(want) > 0)
			for _, m := range got {
				if w, found := want[m.ID]; !found || !reflect.DeepEqual(w, m) {
					ok = false
				}
			}
			if !ok {
				rep.LookupMismatches++
				rep.sample(&rep.LookupSamples, fmt.Sprintf("%s %s@%s got=%d want=%d", label, q.pkg, q.ver, len(got), len(want)))
			}
		}
	}
	checkLookup("full", engine)
	for _, rs := range byAdv {
		if len(rs) > 0 && rs[0].MetaOf().Kind == fst.KindMalware {
			rep.MalwareAdvisories++
		}
	}

	// ---- CHECK 6: delta equivalence ----
	// The shipped bundle is a full build plus a chain of deltas, so the delta
	// path must answer exactly like a full build. Hold a random slice of real
	// advisories out of the base, re-add them through ApplyDelta (both kept in
	// the secondary layer and compacted into a new base), and compare verdicts
	// with the full engine on every package the held-out advisories touch plus
	// the differential query set. Many held-out advisories share a package with
	// advisories that stay in the base — the case a per-package replace broke.
	advIDs := sortedKeys(byAdv)
	rng.Shuffle(len(advIDs), func(i, j int) { advIDs[i], advIDs[j] = advIDs[j], advIDs[i] })
	held := advIDs[:int(float64(len(advIDs))**deltaFrac)]
	rep.DeltaAdvisories = len(held)
	heldSet := make(map[string]struct{}, len(held))
	var heldRanges []fst.ExtractedRange
	for _, id := range held {
		heldSet[id] = struct{}{}
		heldRanges = append(heldRanges, byAdv[id]...)
	}
	var baseRanges []fst.ExtractedRange
	for _, rs := range byPkg {
		for _, r := range rs {
			if _, ok := heldSet[r.Adv]; !ok {
				baseRanges = append(baseRanges, r)
			}
		}
	}
	deltaQueries := append([]pkgVer(nil), diffQueries...)
	seenPkg := map[string]struct{}{}
	for _, r := range heldRanges {
		if _, dup := seenPkg[r.Pkg]; dup {
			continue
		}
		seenPkg[r.Pkg] = struct{}{}
		if len(byPkg[r.Pkg]) > len(byAdvForPkg(byPkg[r.Pkg], heldSet)) {
			rep.DeltaSharedPkgs++
		}
		for _, v := range ownBoundaryVersions(*eco, byPkg[r.Pkg]) {
			deltaQueries = append(deltaQueries, pkgVer{r.Pkg, v})
		}
	}
	for _, mode := range []struct {
		name      string
		threshold int
	}{{"secondary", 1 << 30}, {"compacted", 1}} {
		deltaEngine, closeDelta := buildDeltaRoundTrip(ctx, *eco, baseRanges, held, heldRanges, mode.threshold)
		for _, q := range deltaQueries {
			rep.DeltaTotal++
			if got, want := deltaEngine.Check(*eco, q.pkg, q.ver), engine.Check(*eco, q.pkg, q.ver); got != want {
				rep.DeltaMismatches++
				rep.sample(&rep.DeltaSamples, fmt.Sprintf("%s %s@%s delta=%v full=%v", mode.name, q.pkg, q.ver, got, want))
			}
		}
		checkLookup(mode.name, deltaEngine)
		closeDelta()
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
func groundTruth(zipBytes []byte, shard string) (byPkg, byAdv map[string][]fst.ExtractedRange, raw map[string][]rawAffected, advisories int, err error) {
	zr, zerr := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if zerr != nil {
		return nil, nil, nil, 0, zerr
	}
	byPkg = make(map[string][]fst.ExtractedRange)
	byAdv = make(map[string][]fst.ExtractedRange)
	raw = make(map[string][]rawAffected)
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		rc, oerr := f.Open()
		if oerr != nil {
			return nil, nil, nil, 0, oerr
		}
		data, rerr := io.ReadAll(rc)
		rc.Close()
		if rerr != nil {
			return nil, nil, nil, 0, rerr
		}
		var rec fst.OSVRecord
		if jerr := json.Unmarshal(data, &rec); jerr != nil {
			return nil, nil, nil, 0, fmt.Errorf("%s: %w", f.Name, jerr) // the builder fails on it too
		}
		if rec.Withdrawn != "" {
			continue
		}
		advisories++
		for _, r := range fst.ExtractRangesFromRecord(shard, &rec) {
			byPkg[r.Pkg] = append(byPkg[r.Pkg], r)
			byAdv[r.Adv] = append(byAdv[r.Adv], r)
		}
		for _, a := range rec.Affected {
			if a.Package.Ecosystem != shard && !strings.HasPrefix(a.Package.Ecosystem, shard+":") {
				continue
			}
			ra := rawAffected{versions: a.Versions}
			for _, rg := range a.Ranges {
				if rg.Type != "GIT" {
					ra.ranges = append(ra.ranges, eventsOf(rg.Events))
				}
			}
			pkg := fst.NormalizePkg(shard, a.Package.Name)
			raw[pkg] = append(raw[pkg], ra)
		}
	}
	return byPkg, byAdv, raw, advisories, nil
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
	return openRoundTrip(ctx, eco, res)
}

// openRoundTrip packs a shard into a bundle on disk and loads it back through
// the consumer Open/FileBundleSource path.
func openRoundTrip(ctx context.Context, eco string, res *fst.BuildShardResult) (*fst.Engine, func()) {
	tmp, err := os.CreateTemp("", "validate-fst-*.tar")
	if err != nil {
		die("temp bundle: %v", err)
	}
	manifest := &fst.Manifest{BuiltAt: time.Now(), Shards: []string{eco}}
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

// byAdvForPkg returns the package's ranges whose advisory is in held.
func byAdvForPkg(rs []fst.ExtractedRange, held map[string]struct{}) []fst.ExtractedRange {
	var out []fst.ExtractedRange
	for _, r := range rs {
		if _, ok := held[r.Adv]; ok {
			out = append(out, r)
		}
	}
	return out
}

// buildDeltaRoundTrip builds a base from baseRanges, applies the held-out
// advisories as one delta, and loads the result through the consumer path.
func buildDeltaRoundTrip(ctx context.Context, eco string, baseRanges []fst.ExtractedRange, ids []string, deltaRanges []fst.ExtractedRange, threshold int) (*fst.Engine, func()) {
	base, err := fst.BuildShardFromRanges(eco, baseRanges)
	if err != nil {
		die("build delta base: %v", err)
	}
	res, err := fst.ApplyDeltaToResult(&fst.BuildShardResult{Shard: eco, Data: base}, ids, deltaRanges, threshold)
	if err != nil {
		die("apply delta: %v", err)
	}
	return openRoundTrip(ctx, eco, res)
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
	DiffUnknown    int
	DiffSamples    []string

	ParityTotal     int
	ParityFN        int
	ParityFP        int
	ParityFNSamples []string
	ParityFPSamples []string

	DeltaAdvisories int
	DeltaSharedPkgs int
	DeltaTotal      int
	DeltaMismatches int
	DeltaSamples    []string

	NegativeSamples int
	FalsePositives  int
	FPSamples       []string

	DeterminismChecked    int
	DeterminismMismatches int

	LookupTotal       int
	LookupMismatches  int
	LookupSamples     []string
	MalwareAdvisories int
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
		r.DiffUnknown == 0 &&
		r.FalsePositives == 0 &&
		r.DeterminismMismatches == 0 &&
		r.DeltaMismatches == 0 &&
		r.LookupMismatches == 0 &&
		r.ParityFN == 0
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
	fmt.Fprintf(&b, "| delta ≡ full build (secondary + compacted) | %s | %d / %d verdicts disagreed; %d advisories re-added as a delta, %d of their packages also keep base advisories |\n",
		pass(r.DeltaMismatches == 0), r.DeltaMismatches, r.DeltaTotal, r.DeltaAdvisories, r.DeltaSharedPkgs)
	fmt.Fprintf(&b, "| lookup names exactly the covering advisories, with kind / severity / aliases (full, secondary, compacted) | %s | %d / %d lookups disagreed with the oracle; %d malware advisories |\n",
		pass(r.LookupMismatches == 0), r.LookupMismatches, r.LookupTotal, r.MalwareAdvisories)
	fmt.Fprintf(&b, "| parity with api.osv.dev's matching (ported) | %s | %d / %d answered clean where OSV says affected; %d the other way (blocking side) |\n",
		pass(r.ParityFN == 0), r.ParityFN, r.ParityTotal, r.ParityFP)
	fmt.Fprintf(&b, "| no unknown verdicts (every stored bound evaluable) | %s | %d / %d differential queries answered `unknown` — `IsKnownVulnerable` would report them clean, and the OSV-parity check can't cover them |\n",
		pass(r.DiffUnknown == 0), r.DiffUnknown, r.DiffTotal)
	fmt.Fprintln(&b)

	for label, samples := range map[string][]string{
		"recall-miss":    r.MissSamples,
		"safe-version":   r.SafeVersionSamples,
		"differential":   r.DiffSamples,
		"false-positive": r.FPSamples,
		"delta":          r.DeltaSamples,
		"lookup":         r.LookupSamples,
		"osv-parity-FN":  r.ParityFNSamples,
		"osv-parity-FP":  r.ParityFPSamples,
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
