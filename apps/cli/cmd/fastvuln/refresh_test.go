package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/oci"
)

// The env tokens come first and gh's login last, without repeats, and gh is
// asked without them (it would echo GH_TOKEN back).
func TestGithubTokenOrder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake gh is a shell script")
	}
	bin := t.TempDir()
	script := "#!/bin/sh\nif [ -n \"$GH_TOKEN$GITHUB_TOKEN\" ]; then echo leaked; else echo login; fi\n"
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("GH_TOKEN", "env")
	t.Setenv("GITHUB_TOKEN", "env")
	got := githubToken(context.Background())
	want := []oci.Credential{{Username: "fastvuln", Password: "env"}, {Username: "fastvuln", Password: "login"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("githubToken = %+v, want %+v", got, want)
	}
}
