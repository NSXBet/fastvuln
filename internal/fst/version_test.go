package fst

import "testing"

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
