package fst

import (
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/semantic"
	"golang.org/x/mod/semver"
)

// CanonicalVersion is the comparable representation of a version string for
// a given OSV ecosystem.
type CanonicalVersion interface {
	Less(o CanonicalVersion) bool
	Equal(o CanonicalVersion) bool
}

type semverVersion struct {
	canonical string
}

func (a semverVersion) Less(o CanonicalVersion) bool {
	return semver.Compare(a.canonical, o.(semverVersion).canonical) < 0
}

func (a semverVersion) Equal(o CanonicalVersion) bool {
	return semver.Compare(a.canonical, o.(semverVersion).canonical) == 0
}

// semanticVersion wraps osv-scalibr's per-ecosystem comparator — the version
// rules osv-scanner matches OSV ranges with (PEP 440, Maven ComparableVersion,
// NuGet, RubyGems, …). Both sides of a comparison come from the same shard, so
// Compare never sees two different concrete types.
type semanticVersion struct {
	v semantic.Version
}

func (a semanticVersion) cmp(o CanonicalVersion) (int, bool) {
	b, ok := o.(semanticVersion)
	if !ok {
		return 0, false
	}
	c, err := a.v.Compare(b.v)
	return c, err == nil
}

func (a semanticVersion) Less(o CanonicalVersion) bool {
	c, ok := a.cmp(o)
	return ok && c < 0
}

func (a semanticVersion) Equal(o CanonicalVersion) bool {
	c, ok := a.cmp(o)
	return ok && c == 0
}

// semanticShards are the shards compared with osv-scalibr's semantic package.
// npm, Go and crates.io stay on golang.org/x/mod/semver: strict SemVer is
// exactly their scheme, and it compares without allocating on the hot path.
var semanticShards = map[string]bool{
	"PyPI":      true,
	"Maven":     true,
	"NuGet":     true,
	"RubyGems":  true,
	"Packagist": true,
	"Pub":       true,
	"Hex":       true,
}

// ParseVersion canonicalizes raw for the given shard.
// Returns ok=false for unknown shards or unparseable versions.
//
// Every shard the builder can index must be listed here: a shard with no
// comparator answers "not vulnerable" for every query, which is how PyPI,
// Maven and NuGet once read as entirely clean.
func ParseVersion(shard, raw string) (CanonicalVersion, bool) {
	switch shard {
	case "npm", "Go", "crates.io":
		v := raw
		if len(v) == 0 || v[0] != 'v' {
			v = "v" + v
		}
		if !semver.IsValid(v) {
			if v = coerceSemver(raw); v == "" {
				return nil, false
			}
		}
		return semverVersion{semver.Canonical(v)}, true
	}
	if !semanticShards[shard] || raw == "" {
		return nil, false
	}
	v, err := semantic.Parse(raw, shard)
	if err != nil {
		return nil, false
	}
	return semanticVersion{v}, true
}

var semverLike = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(.*)$`)

// coerceSemver repairs a not-quite-SemVer string the way osv.dev does before
// comparing (osv/semver_index.py: coerce): leading zeros dropped from numeric
// components, missing minor/patch filled with 0, and a bare suffix turned into
// a prerelease. Advisories carry such bounds — moby's "19.03.0" in the Go
// shard, calendar-style "2026.05.1" in npm — and without this every lookup on
// those packages could only answer "unknown". Returns "" (with the leading
// "v") when the result still isn't valid SemVer.
func coerceSemver(raw string) string {
	m := semverLike.FindStringSubmatch(raw)
	if m == nil {
		return ""
	}
	num := func(s string) string {
		if s == "" {
			return "0"
		}
		s = strings.TrimLeft(s, "0")
		if s == "" {
			return "0"
		}
		return s
	}
	suffix := m[4]
	if suffix != "" && suffix[0] != '-' && suffix[0] != '+' {
		suffix = "-" + strings.TrimLeft(suffix, ".")
	}
	// Numeric prerelease identifiers may not have leading zeros either.
	if i := strings.IndexByte(suffix, '+'); suffix != "" && suffix[0] == '-' {
		pre, build := suffix[1:], ""
		if i >= 0 {
			pre, build = suffix[1:i], suffix[i:]
		}
		ids := strings.Split(pre, ".")
		for j, id := range ids {
			if id != "" && strings.Trim(id, "0123456789") == "" {
				ids[j] = num(id)
			}
		}
		suffix = "-" + strings.Join(ids, ".") + build
	}
	v := "v" + num(m[1]) + "." + num(m[2]) + "." + num(m[3]) + suffix
	if !semver.IsValid(v) {
		return ""
	}
	return v
}

// SupportedShard reports whether ParseVersion has a comparator for shard.
func SupportedShard(shard string) bool {
	switch shard {
	case "npm", "Go", "crates.io":
		return true
	}
	return semanticShards[shard]
}
