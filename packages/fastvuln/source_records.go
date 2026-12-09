package fastvuln

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

const (
	// maxNPMFeedName follows npm's package name length limit.
	maxNPMFeedName = 214
	// maxPyPIFeedName is a local safety cap. PEP 508 limits syntax, not length.
	maxPyPIFeedName = 200
	// maxOtherFeedName bounds names outside npm and PyPI.
	maxOtherFeedName = 512
	// maxFeedVersion bounds any exact version or interval endpoint.
	maxFeedVersion = 256
	// maxFeedRecordsPerPackage bounds work to encode and scan one package row.
	maxFeedRecordsPerPackage = 1024
	// maxFeedIDsPerPackage bounds advisory metadata read for one package.
	maxFeedIDsPerPackage = 64
)

var (
	npmFeedName       = regexp.MustCompile(`^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9-][a-z0-9._-]*$`)
	pyPIFeedName      = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	plainFeedName     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	mavenFeedName     = regexp.MustCompile(`^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$`)
	packagistFeedName = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$`)
	pubHexFeedName    = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	fullSemver        = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+]|$)`)
	// PEP 440 allows aliases and implicit zeroes, but not legacy versions.
	pep440FeedVersion = regexp.MustCompile(`(?i)^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?(?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?(?:[-_.]?dev[-_.]?[0-9]*)?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)
	dottedFeedVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){0,3}(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
	rubyFeedVersion   = regexp.MustCompile(`^[0-9]+(?:\.[A-Za-z0-9]+)*(?:-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*)?$`)
	// Maven accepts qualifier-only versions as well as numeric releases.
	mavenFeedVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
)

func validateFeedName(eco, name string) error {
	limit := maxOtherFeedName
	switch eco {
	case "npm":
		limit = maxNPMFeedName
	case "PyPI":
		limit = maxPyPIFeedName
	}
	if len(name) > limit {
		return fmt.Errorf("package name exceeds %d bytes", limit)
	}
	var valid bool
	switch eco {
	case "npm":
		valid = npmFeedName.MatchString(name) && name != "node_modules" && name != "favicon.ico"
	case "PyPI":
		valid = pyPIFeedName.MatchString(name)
	case "Go":
		valid = module.CheckPath(name) == nil
	case "Maven":
		valid = mavenFeedName.MatchString(name)
	case "Packagist":
		valid = packagistFeedName.MatchString(name)
	case "Pub", "Hex":
		valid = pubHexFeedName.MatchString(name)
	default:
		valid = plainFeedName.MatchString(name)
	}
	if !valid {
		return fmt.Errorf("invalid %s package name %q", eco, name)
	}
	return nil
}

func parseFeedVersion(eco, raw string) (fst.CanonicalVersion, bool) {
	var valid bool
	switch eco {
	case "npm", "Go", "crates.io", "Pub", "Hex":
		v := raw
		if eco == "Go" && !strings.HasPrefix(v, "v") {
			return nil, false
		}
		v = strings.TrimPrefix(v, "v")
		valid = fullSemver.MatchString(v) && semver.IsValid("v"+v)
	case "PyPI":
		valid = pep440FeedVersion.MatchString(raw)
	case "NuGet":
		valid = dottedFeedVersion.MatchString(raw)
	case "Packagist":
		valid = dottedFeedVersion.MatchString(strings.TrimPrefix(raw, "v"))
	case "RubyGems":
		valid = rubyFeedVersion.MatchString(raw)
	case "Maven":
		valid = mavenFeedVersion.MatchString(raw)
	}
	if !valid {
		return nil, false
	}
	return fst.ParseVersion(eco, raw)
}

func validateFeedRelease(eco, pkg, version string) error {
	if eco == "Go" {
		// An exact release belongs to a module path. Interval bounds can
		// instead be cutoffs, such as a v3.0.0 ceiling on a /v2 module.
		return module.Check(pkg, version)
	}
	return nil
}

type sourcePackage struct {
	ecosystem, name string
}

type feedTarget struct {
	intro, end string
	kind       uint8
}

type feedPackageStats struct {
	rows    int
	ids     map[string]struct{}
	targets map[feedTarget]struct{}
}

func (s *feedPackageStats) add(r fst.ExtractedRange) error {
	s.rows++
	if s.rows > maxFeedRecordsPerPackage {
		return fmt.Errorf("records per package exceeds %d", maxFeedRecordsPerPackage)
	}
	s.ids[r.Adv] = struct{}{}
	if len(s.ids) > maxFeedIDsPerPackage {
		return fmt.Errorf("distinct IDs per package exceeds %d", maxFeedIDsPerPackage)
	}
	s.addTarget(r)
	return nil
}

func (s *feedPackageStats) addTarget(r fst.ExtractedRange) {
	if s.targets == nil {
		s.targets = map[feedTarget]struct{}{}
	}
	intro := r.Intro
	if r.Kind != fst.KindPoint && intro == "0" {
		intro = ""
	}
	kind := r.Kind
	if r.Fixed == "" && kind == fst.KindLastAffected {
		kind = fst.KindFixedExclusive
	}
	s.targets[feedTarget{intro, r.Fixed, kind}] = struct{}{}
}

// legacyFeedCounts reconstructs a baseline for a feed installed before
// distinct counts were persisted. Its raw row count is not comparable.
func legacyFeedCounts(ctx context.Context, snap *localdb.Snapshot) (map[string]int, error) {
	dir := snap.Directory()
	manifest, err := fst.ReadDirManifest(dir)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int, len(manifest.Shards))
	for _, eco := range manifest.Shards {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ranges, err := fst.ReadDirRanges(dir, manifest, eco)
		if err != nil {
			return nil, err
		}
		stats := map[string]*feedPackageStats{}
		for _, r := range ranges {
			pkg := fst.NormalizePkg(eco, r.Pkg)
			if stats[pkg] == nil {
				stats[pkg] = &feedPackageStats{}
			}
			stats[pkg].addTarget(r)
		}
		for _, p := range stats {
			counts[eco] += p.distinctTargets(eco)
		}
	}
	return counts, nil
}

func (s *feedPackageStats) distinctTargets(eco string) int {
	if len(s.targets) < 2 {
		return len(s.targets)
	}
	type target struct {
		lo, hi fst.CanonicalVersion
		kind   uint8
	}
	all := make([]target, 0, len(s.targets))
	for r := range s.targets {
		lo, _ := fst.ParseVersion(eco, r.intro)
		hi, _ := fst.ParseVersion(eco, r.end)
		kind := r.kind
		if kind == fst.KindLastAffected && lo != nil && hi != nil && lo.Equal(hi) {
			kind = fst.KindPoint
		}
		if kind == fst.KindPoint {
			hi = nil
		}
		all = append(all, target{lo, hi, kind})
	}
	compareVersion := func(a, b fst.CanonicalVersion) int {
		switch {
		case a == nil && b == nil:
			return 0
		case a == nil:
			return -1
		case b == nil:
			return 1
		case a.Less(b):
			return -1
		case b.Less(a):
			return 1
		default:
			return 0
		}
	}
	compare := func(a, b target) int {
		if a.kind != b.kind {
			return int(a.kind) - int(b.kind)
		}
		if order := compareVersion(a.lo, b.lo); order != 0 {
			return order
		}
		return compareVersion(a.hi, b.hi)
	}
	slices.SortFunc(all, compare)
	return len(slices.CompactFunc(all, func(a, b target) bool { return compare(a, b) == 0 }))
}

func checkFeedDrift(previous, current map[string]int, factor int) error {
	changedTooFar := func(eco string, before, after int) error {
		// Compare the ratio without multiplying by an arbitrary caller limit.
		if min(before, after) == 0 || (max(before, after)-1)/min(before, after) >= factor {
			return fmt.Errorf("%s: record count changed from %d to %d (limit factor %d)", eco, before, after, factor)
		}
		return nil
	}
	if len(previous) == 0 {
		return nil
	}
	for eco, before := range previous {
		if err := changedTooFar(eco, before, current[eco]); err != nil {
			return err
		}
	}
	for eco, after := range current {
		if _, ok := previous[eco]; !ok {
			return changedTooFar(eco, 0, after)
		}
	}
	return nil
}
