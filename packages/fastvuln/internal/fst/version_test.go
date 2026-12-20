package fst

import (
	"context"
	"strings"
	"testing"
)

func TestParseVersion_ValidNpm(t *testing.T) {
	cases := []struct {
		raw string
	}{
		{"1.0.0"},
		{"1.0.0-alpha"},
		{"2.3.4"},
	}
	for _, c := range cases {
		_, ok := ParseVersion("npm", c.raw)
		if !ok {
			t.Errorf("ParseVersion(npm, %q) = false, want true", c.raw)
		}
	}
}

func TestParseVersion_ValidGo(t *testing.T) {
	_, ok := ParseVersion("Go", "1.21.0")
	if !ok {
		t.Error("ParseVersion(Go, 1.21.0) = false, want true")
	}
}

func TestParseVersion_UnknownShard(t *testing.T) {
	_, ok := ParseVersion("pypi", "1.0.0")
	if ok {
		t.Error("ParseVersion(pypi, 1.0.0) = true, want false")
	}
}

func TestParseVersion_InvalidVersion(t *testing.T) {
	_, ok := ParseVersion("npm", "not-a-semver")
	if ok {
		t.Error("ParseVersion(npm, not-a-semver) = true, want false")
	}
}

func TestParseVersion_PreReleaseOrdering(t *testing.T) {
	// 1.0.0-alpha < 1.0.0 < 1.0.1-beta < 1.0.1
	versions := []string{"1.0.0-alpha", "1.0.0", "1.0.1-beta", "1.0.1"}
	parsed := make([]CanonicalVersion, len(versions))
	for i, v := range versions {
		cv, ok := ParseVersion("npm", v)
		if !ok {
			t.Fatalf("ParseVersion(npm, %q) = false, want true", v)
		}
		parsed[i] = cv
	}
	for i := 0; i < len(parsed)-1; i++ {
		if !parsed[i].Less(parsed[i+1]) {
			t.Errorf("expected %q < %q", versions[i], versions[i+1])
		}
	}
}

func TestParseVersion_EqualVersions(t *testing.T) {
	a, ok := ParseVersion("npm", "1.0.0")
	if !ok {
		t.Fatal("ParseVersion failed")
	}
	b, ok := ParseVersion("npm", "1.0.0")
	if !ok {
		t.Fatal("ParseVersion failed")
	}
	if !a.Equal(b) {
		t.Error("1.0.0 should equal 1.0.0")
	}
	if a.Less(b) || b.Less(a) {
		t.Error("1.0.0 should not be less than 1.0.0")
	}
}

// Ecosystem-specific ordering that strict SemVer gets wrong or can't parse.
// Each pair is (lower, higher) under that ecosystem's own rules.
func TestParseVersion_EcosystemOrdering(t *testing.T) {
	cases := []struct{ shard, lo, hi string }{
		{"PyPI", "1.0rc1", "1.0"},
		{"PyPI", "1.0", "1.0.post1"},
		{"PyPI", "1.0.dev1", "1.0a1"},
		{"PyPI", "2.9", "2.10"},
		{"PyPI", "1!0.1", "1!1.0"},
		{"Maven", "1.0-alpha-1", "1.0"},
		{"Maven", "1.0-SNAPSHOT", "1.0"},
		{"Maven", "2.14.1", "2.15.0"},
		{"Maven", "1.0", "1.0-sp1"},
		{"NuGet", "1.0.0", "1.0.0.1"},
		{"NuGet", "1.0.0-beta", "1.0.0"},
		{"NuGet", "12.0.3", "13.0.1"},
		{"RubyGems", "1.0.a", "1.0"},
		{"Packagist", "1.0.0-beta1", "1.0.0"},
		{"Packagist", "1.0-RC1", "1.0.0"},
		{"Packagist", "2.4.6", "2.4.6-p1"},
		{"Packagist", "2.4.6-p1", "2.4.6-p11"},
		{"Pub", "1.0.0-dev", "1.0.0"},
		{"Hex", "1.0.0-rc.1", "1.0.0"},
	}
	for _, c := range cases {
		lo, ok1 := ParseVersion(c.shard, c.lo)
		hi, ok2 := ParseVersion(c.shard, c.hi)
		if !ok1 || !ok2 {
			t.Errorf("%s: parse %q ok=%v, %q ok=%v", c.shard, c.lo, ok1, c.hi, ok2)
			continue
		}
		if !lo.Less(hi) || hi.Less(lo) || lo.Equal(hi) {
			t.Errorf("%s: want %q < %q", c.shard, c.lo, c.hi)
		}
	}
}

func TestParseVersion_EcosystemEquality(t *testing.T) {
	cases := []struct{ shard, a, b string }{
		{"PyPI", "1.0", "1.0.0"},
		{"PyPI", "1.0RC1", "1.0rc1"},
		{"Maven", "1.0", "1.0.0"},
		{"NuGet", "1.0.0", "1.0.0.0"},
		{"Packagist", "v3.0", "3.0.0"},
		{"Packagist", "3.0-beta1", "3.0.0.0-beta1"},
	}
	for _, c := range cases {
		a, _ := ParseVersion(c.shard, c.a)
		b, _ := ParseVersion(c.shard, c.b)
		if a == nil || b == nil || !a.Equal(b) {
			t.Errorf("%s: want %q == %q", c.shard, c.a, c.b)
		}
	}
}

// A Composer branch is vulnerable when every version is, and otherwise
// undecided: never clean, never matched by how its name happens to sort.
func TestComposerBranch(t *testing.T) {
	for _, branch := range []string{"dev-main", "2.x-dev", "2.1.X-dev"} {
		qv, ok := ParseVersion("Packagist", branch)
		if !ok {
			t.Fatalf("%s does not parse", branch)
		}
		for _, c := range []struct {
			intro, fixed        string
			contains, evaluable bool
		}{
			{"0", "", true, true},
			{"0", "3.0.0", false, false},
			{"2.0.0", "2.5.0", false, false},
			{"2.0.0", "", false, false},
		} {
			contains, evaluable := rangeContains("Packagist", qv, c.intro, c.fixed, KindFixedExclusive)
			if contains != c.contains || evaluable != c.evaluable {
				t.Errorf("%s in [%s, %s): contains %v evaluable %v", branch, c.intro, c.fixed, contains, evaluable)
			}
		}
	}
}

// Non-PEP 440 strings parse as "legacy" versions that sort below every PEP 440
// one — osv-scanner's (and old setuptools') behaviour. Only "" is rejected.
func TestParseVersion_PyPILegacyAndEmpty(t *testing.T) {
	legacy, ok := ParseVersion("PyPI", "not a version!")
	if !ok {
		t.Fatal("legacy PyPI version rejected")
	}
	if v, _ := ParseVersion("PyPI", "0.0.1"); !legacy.Less(v) {
		t.Error("legacy version should sort below 0.0.1")
	}
	if _, ok := ParseVersion("PyPI", ""); ok {
		t.Error("ParseVersion(PyPI, \"\") = true, want false")
	}
}

func TestOpenRejectsShardWithoutComparator(t *testing.T) {
	_, err := Open(context.Background(), Config{Shards: []string{"Ubuntu"}}, &FileBundleSource{Path: "/nonexistent"})
	if err == nil || !strings.Contains(err.Error(), "no version comparator") {
		t.Fatalf("want a comparator error before any fetch, got %v", err)
	}
}

// Bounds osv.dev coerces into SemVer before comparing; without the same
// coercion they don't parse and every lookup on the package is "unknown".
func TestParseVersion_CoercesLikeOSV(t *testing.T) {
	same := []struct{ shard, raw, canonical string }{
		{"Go", "19.03.0", "19.3.0"},
		{"npm", "2026.05.1", "2026.5.1"},
		{"Go", "1.07", "1.7.0"},
		{"Go", "4.072", "4.72.0"},
		{"Go", "2.10-rc2", "2.10.0-rc2"},
		{"Go", "9.6.0b1", "9.6.0-b1"},
		{"npm", "1.0.0-beta.01", "1.0.0-beta.1"},
	}
	for _, c := range same {
		a, ok1 := ParseVersion(c.shard, c.raw)
		b, ok2 := ParseVersion(c.shard, c.canonical)
		if !ok1 || !ok2 || !a.Equal(b) {
			t.Errorf("%s: %q should parse as %q (ok=%v,%v)", c.shard, c.raw, c.canonical, ok1, ok2)
		}
	}
	lo, _ := ParseVersion("Go", "19.03.0")
	hi, _ := ParseVersion("Go", "19.3.5+incompatible")
	if lo == nil || hi == nil || !lo.Less(hi) {
		t.Error("19.03.0 should sort below 19.3.5+incompatible")
	}
	for _, bad := range []string{"", "latest", "a.b.c"} {
		if _, ok := ParseVersion("npm", bad); ok {
			t.Errorf("ParseVersion(npm, %q) = ok, want rejected", bad)
		}
	}
}
