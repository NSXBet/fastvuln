package main

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	build := func(v string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Version: v}}
	}
	tests := []struct {
		name    string
		ldflags string
		info    *debug.BuildInfo
		want    string
	}{
		{"release archive keeps the ldflags value", "1.2.3", build("v9.9.9"), "1.2.3"},
		{"go install uses the module version", "dev", build("v1.2.3"), "1.2.3"},
		{"go install of a prerelease", "dev", build("v1.2.3-rc.1"), "1.2.3-rc.1"},
		{"go install of a commit", "dev", build("v0.0.2-0.20260101000000-abcdef123456+dirty"), "0.0.2-0.20260101000000-abcdef123456+dirty"},
		{"build from a checkout", "dev", build("(devel)"), "dev"},
		{"empty module version", "dev", build(""), "dev"},
		{"no build info", "dev", nil, "dev"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveVersion(tc.ldflags, tc.info); got != tc.want {
				t.Fatalf("resolveVersion(%q) = %q, want %q", tc.ldflags, got, tc.want)
			}
		})
	}
}
