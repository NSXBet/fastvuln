package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func noLookPath(string) (string, error) { return "", errors.New("not found") }

func TestPinBinCopiesOutOfAnNpmPackage(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "cache", "node_modules", "@nsxbet", "fastvuln-linux-x64", "bin", "fastvuln")
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "config", "fastvuln")
	var stderr bytes.Buffer
	for range 2 { // a second install replaces the copy
		got, err := pinBin(src, src, cfg, noLookPath, &stderr)
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(got) != filepath.Join(cfg, "bin") {
			t.Fatalf("pinned %s, want a copy under %s", got, cfg)
		}
		data, err := os.ReadFile(got)
		if err != nil || string(data) != "binary" {
			t.Fatalf("copy: %q %v", data, err)
		}
		if info, _ := os.Stat(got); runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("copy is not executable: %v", info.Mode())
		}
	}
	if !strings.Contains(stderr.String(), "copied the binary") {
		t.Fatalf("no note about the copy: %q", stderr.String())
	}
}

func TestPinBinKeepsTheHomebrewLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cellar := filepath.Join(dir, "Cellar", "fastvuln", "1.2.3", "bin", "fastvuln")
	link := filepath.Join(dir, "bin", "fastvuln")
	for _, d := range []string{filepath.Dir(cellar), filepath.Dir(link)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(cellar, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cellar, link); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	// macOS: started by the link.
	if got, err := pinBin(link, cellar, dir, noLookPath, &stderr); err != nil || got != link {
		t.Fatalf("started by the link: %s %v", got, err)
	}
	// Linux: the executable is already resolved; PATH has the link.
	onPath := func(string) (string, error) { return link, nil }
	if got, err := pinBin(cellar, cellar, dir, onPath, &stderr); err != nil || got != link {
		t.Fatalf("link on PATH: %s %v", got, err)
	}
	// No link anywhere: the versioned path, with a warning.
	if got, err := pinBin(cellar, cellar, dir, noLookPath, &stderr); err != nil || got != cellar {
		t.Fatalf("no link: %s %v", got, err)
	}
	if !strings.Contains(stderr.String(), "brew upgrade") {
		t.Fatalf("no warning: %q", stderr.String())
	}
}

func TestPinBinLeavesAPlainInstallAlone(t *testing.T) {
	var stderr bytes.Buffer
	got, err := pinBin("/usr/local/bin/fastvuln", "/usr/local/bin/fastvuln", t.TempDir(), noLookPath, &stderr)
	if err != nil || got != "/usr/local/bin/fastvuln" || stderr.Len() != 0 {
		t.Fatalf("%s %v %q", got, err, stderr.String())
	}
}
