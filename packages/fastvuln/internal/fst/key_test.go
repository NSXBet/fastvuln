package fst

import "testing"

func TestNormalizePkg(t *testing.T) {
	cases := []struct{ shard, in, want string }{
		{"PyPI", "PyYAML", "pyyaml"},
		{"PyPI", "zope.interface", "zope-interface"},
		{"PyPI", "Foo__Bar-._Baz", "foo-bar-baz"},
		{"PyPI", "django", "django"},
		{"NuGet", "Newtonsoft.Json", "newtonsoft.json"},
		{"Packagist", "WWBN/AVideo", "wwbn/avideo"},
		{"npm", "JSONStream", "JSONStream"},
		{"Go", "github.com/BurntSushi/toml", "github.com/BurntSushi/toml"},
		{"Maven", "org.Example:Foo", "org.Example:Foo"},
	}
	for _, c := range cases {
		if got := NormalizePkg(c.shard, c.in); got != c.want {
			t.Errorf("NormalizePkg(%s, %q) = %q, want %q", c.shard, c.in, got, c.want)
		}
	}
}

// An advisory filed under one spelling must match a query under another
// spelling of the same package, in both the base and the delta layer.
func TestLookupMatchesAnySpellingOfTheName(t *testing.T) {
	cases := []struct{ shard, advName, query, ver string }{
		{"PyPI", "PyYAML", "pyyaml", "5.3"},
		{"PyPI", "zope.interface", "Zope_Interface", "5.3"},
		{"NuGet", "Newtonsoft.Json", "newtonsoft.json", "5.3"},
		{"Packagist", "WWBN/AVideo", "wwbn/avideo", "5.3"},
	}
	for _, c := range cases {
		r := parseRecord(t, `{"id":"X","affected":[{"package":{"ecosystem":"`+c.shard+`","name":"`+c.advName+`"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.0"}]}]}]}`)
		ranges := ExtractRangesFromRecord(c.shard, r)
		base := buildEngineFromShardData(t, c.shard, mustBuild(t, c.shard, ranges))
		if !base.IsKnownVulnerable(c.shard, c.query, c.ver) {
			t.Errorf("%s: advisory on %q not matched by query %q (base)", c.shard, c.advName, c.query)
		}
		empty := mustBuild(t, c.shard, nil)
		delta := buildEngineFromShardData(t, c.shard, mustApply(t, empty, []string{"X"}, ranges, 1000))
		if !delta.IsKnownVulnerable(c.shard, c.query, c.ver) {
			t.Errorf("%s: advisory on %q not matched by query %q (secondary)", c.shard, c.advName, c.query)
		}
	}
}
