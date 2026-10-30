package fst

import (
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
			return nil, false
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

// SupportedShard reports whether ParseVersion has a comparator for shard.
func SupportedShard(shard string) bool {
	switch shard {
	case "npm", "Go", "crates.io":
		return true
	}
	return semanticShards[shard]
}
