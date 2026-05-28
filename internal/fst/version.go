package fst

import "golang.org/x/mod/semver"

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

// ParseVersion canonicalizes raw for the given shard.
// Returns ok=false for unknown shards or unparseable versions.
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
	default:
		return nil, false
	}
}
