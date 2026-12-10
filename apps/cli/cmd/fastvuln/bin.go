package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// pinnedBin is the path a hook or the background service runs this binary
// by. It has to outlive the command that installs the hook, or every install
// is refused the day the path disappears:
//
//   - run from an npm package (bunx, npx, a node_modules directory): those
//     directories are temporary, so the binary is copied to
//     <config>/fastvuln/bin and the copy is pinned;
//   - installed by Homebrew: the link in the prefix's bin directory, not the
//     versioned Cellar or Caskroom path it points at, which an upgrade removes;
//   - anything else: the resolved path of the executable.
func pinnedBin(configDir string, stderr io.Writer) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	return pinBin(exe, resolved, configDir, exec.LookPath, stderr)
}

func pinBin(exe, resolved, configDir string, lookPath func(string) (string, error), stderr io.Writer) (string, error) {
	slashed := filepath.ToSlash(resolved)
	switch {
	case strings.Contains(slashed, "/node_modules/"):
		name := "fastvuln"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		dst := filepath.Join(configDir, "bin", name)
		if err := copyExecutable(resolved, dst); err != nil {
			return "", fmt.Errorf("copy the binary out of the npm package: %w", err)
		}
		fmt.Fprintf(stderr, "fastvuln: copied the binary to %s (an npm package directory is temporary); run this command again after upgrading\n", dst)
		return dst, nil
	case strings.Contains(slashed, "/Cellar/") || strings.Contains(slashed, "/Caskroom/"):
		// macOS reports the path the binary was started by; elsewhere the
		// link is the one PATH finds.
		for _, link := range []string{exe, lookup(lookPath)} {
			if link == "" || link == resolved {
				continue
			}
			if r, err := filepath.EvalSymlinks(link); err == nil && r == resolved {
				return link, nil
			}
		}
		fmt.Fprintf(stderr, "fastvuln: %s is a versioned Homebrew path and no link to it is on PATH; run this command again after `brew upgrade`\n", resolved)
	}
	return resolved, nil
}

func lookup(lookPath func(string) (string, error)) string {
	p, err := lookPath("fastvuln")
	if err != nil {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// copyExecutable replaces dst with a copy of src in one rename, so a hook
// that is running the old copy never sees half a file.
func copyExecutable(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".fastvuln-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}
