package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Shims: a directory of symlinks named for package managers that
// all point at this binary. Started under one of those names the binary
// behaves as `fastvuln <tool> <args>` (see shimTool), so a directory on PATH
// covers every way a tool is started: a shell, a script, a mise task, mise
// exec.
//
// npx and uvx say nothing about what they fetch before they run, so there
// is no pre-install check for them: their shims run the real tool behind
// the install proxy when FASTVULN_PROXY=1 and are the real tool otherwise.
//
// No loop is possible: the shim directory comes first on PATH, but realTool
// skips every PATH entry that resolves to this binary, so the shim never finds
// itself and goes on to the real tool.

// shimNames maps each shim to the policy it applies.
var shimNames = map[string]string{"npm": "npm", "npx": "npx", "pip": "pip", "pip3": "pip", "uv": "uv", "uvx": "uvx",
	"pnpm": "pnpm", "yarn": "yarn", "bun": "bun", "poetry": "poetry",
}

// shimOrder lists the shims in a stable order.
var shimOrder = []string{"npm", "npx", "pip", "pip3", "uv", "uvx", "pnpm", "yarn", "bun", "poetry"}

// shimPolicyFile finds a policy installed beside the shim, not beside
// the target binary or in the checkout the shim is checking. The action
// leaves a separate marker so a missing required sidecar cannot enable
// policy discovery.
func shimPolicyFile(argv0 string) (string, error) {
	if filepath.Base(argv0) == argv0 {
		var err error
		argv0, err = exec.LookPath(argv0)
		if err != nil {
			return "", err
		}
	}
	file, err := filepath.Abs(filepath.Join(filepath.Dir(argv0), ".fastvuln-policy.toml"))
	if err != nil {
		return "", err
	}
	_, err = os.Lstat(file)
	if err == nil {
		return file, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	marker := filepath.Join(filepath.Dir(file), ".fastvuln-policy-required")
	_, markerErr := os.Lstat(marker)
	switch {
	case markerErr == nil:
		return "", fmt.Errorf("required sidecar is missing: %w", err)
	case errors.Is(markerErr, os.ErrNotExist):
		return "", nil
	default:
		return "", markerErr
	}
}

// shimTool returns what argv0 is a shim for: the name to look up on PATH and
// the policy to apply, or empty strings when it is not one.
func shimTool(argv0 string) (name, tool string) {
	base := filepath.Base(argv0)
	if i := strings.LastIndexAny(argv0, `/\`); i >= 0 {
		base = argv0[i+1:] // a Windows path on any OS
	}
	name = strings.TrimSuffix(strings.ToLower(base), ".exe")
	tool, ok := shimNames[name]
	if !ok {
		return "", ""
	}
	return name, tool
}

func shims(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "install" && args[0] != "uninstall" && args[0] != "print") {
		fmt.Fprintln(stderr, "usage: fastvuln shims <install|uninstall|print> [--dir DIR]")
		return 2
	}
	action := args[0]
	fs := flag.NewFlagSet("shims "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "the shim directory (default <user config dir>/fastvuln/shims)")
	jsonOut := fs.Bool("json", false, "print what was done as JSON on stdout")
	if code, ok := parseFlags(fs, args[1:]); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "shims: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if runtime.GOOS == "windows" {
		fmt.Fprintln(stderr, "shims: not supported on Windows yet (symlinks need privileges); use the aliases: see the install hooks guide")
		return 1
	}
	cfg, err := os.UserConfigDir()
	if err != nil {
		fmt.Fprintf(stderr, "shims: %v\n", err)
		return 1
	}
	if *dir == "" {
		*dir = filepath.Join(cfg, "fastvuln", "shims")
	}
	abs, err := filepath.Abs(*dir)
	if err != nil {
		fmt.Fprintf(stderr, "shims: %v\n", err)
		return 1
	}
	switch action {
	case "print":
		if *jsonOut {
			writeJSON(stdout, shimsResult{Action: action, Dir: abs, Shims: shimOrder})
			return 0
		}
		fmt.Fprint(stdout, shimSnippets(abs))
		return 0
	case "uninstall":
		removed, err := uninstallShims(abs)
		if err != nil {
			fmt.Fprintf(stderr, "shims: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "removed %d shim(s) from %s\n", len(removed), abs)
		if *jsonOut {
			writeJSON(stdout, shimsResult{Action: action, Dir: abs, Shims: removed})
		}
		return 0
	}
	bin, err := shimBin(filepath.Join(cfg, "fastvuln"), stderr)
	if err != nil {
		fmt.Fprintf(stderr, "shims: %v\n", err)
		return 1
	}
	installed, err := installShims(abs, bin, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "shims: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "installed %s -> %s\n\nnext:\n\n%s", abs, bin, shimSnippets(abs))
	if *jsonOut {
		writeJSON(stdout, shimsResult{Action: action, Dir: abs, Bin: bin, Shims: installed})
	}
	return 0
}

// shimsResult is what `shims --json` prints: the directory, the shims in it
// that the action concerned, and the binary they point at after an install.
type shimsResult struct {
	Action string   `json:"action"`
	Dir    string   `json:"dir"`
	Bin    string   `json:"bin,omitempty"`
	Shims  []string `json:"shims"`
}

// shimBin is the binary the shims point at: the pinned one, copied out of a
// mise install directory too, which a version upgrade removes.
func shimBin(configDir string, stderr io.Writer) (string, error) {
	bin, err := pinnedBin(configDir, stderr)
	if err != nil {
		return "", err
	}
	if !inMiseInstalls(bin) {
		return bin, nil
	}
	dst := filepath.Join(configDir, "bin", "fastvuln")
	if err := copyExecutable(bin, dst); err != nil {
		return "", fmt.Errorf("copy the binary out of the mise install directory: %w", err)
	}
	fmt.Fprintf(stderr, "fastvuln: copied the binary to %s (a mise install directory goes away on upgrade); run this command again after upgrading\n", dst)
	return dst, nil
}

func inMiseInstalls(bin string) bool {
	slashed := filepath.ToSlash(bin)
	if data := os.Getenv("MISE_DATA_DIR"); data != "" && strings.HasPrefix(slashed, strings.TrimSuffix(filepath.ToSlash(data), "/")+"/installs/") {
		return true
	}
	return strings.Contains(slashed, "/mise/installs/")
}

func shimSnippets(dir string) string {
	return fmt.Sprintf(`shim directory: %[1]s

1. Put it first on PATH, in your shell profile:

     export PATH=%[2]s:"$PATH"

2. Or let mise do it for a project, in mise.toml (it comes before the tools mise installs):

     [env]
     _.path = [%[3]q]

Check with: which npm   (it should print %[4]s)
`, dir, shellQuote(dir), dir, filepath.Join(dir, "npm"))
}

// shellQuote quotes s for a POSIX shell only when it needs it.
func shellQuote(s string) string {
	if !strings.ContainsAny(s, " \t\"'$`\\!&;|<>()*?[]{}#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ownedShim reports whether path is a symlink to a fastvuln binary: its
// target is named fastvuln, or resolves to this binary or to the pinned one.
func ownedShim(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return false
	}
	target, err := os.Readlink(path)
	if err != nil {
		return false
	}
	base := strings.TrimSuffix(filepath.Base(target), ".exe")
	if base == "fastvuln" {
		return true
	}
	self, err := os.Executable()
	if err != nil {
		return false
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && resolved == self
}

func nativeCheckTool(tool string) bool {
	switch tool {
	case "pnpm", "yarn", "bun", "poetry":
		return true
	default:
		return false
	}
}

// installShims replaces links it owns and skips foreign entries for the
// proxy-only shims. A conflict with an original shim still stops installation
// before any links are changed.
func installShims(dir, bin string, stderr io.Writer) ([]string, error) {
	installed := make([]string, 0, len(shimOrder))
	for _, name := range shimOrder {
		path := filepath.Join(dir, name)
		if _, err := os.Lstat(path); err == nil && !ownedShim(path) {
			if name == "npx" || name == "uvx" || nativeCheckTool(name) {
				fmt.Fprintf(stderr, "shims: warning: skipping %q because it is not a fastvuln shim; move it away and rerun fastvuln shims install --dir %s\n",
					path, shellQuote(dir))
				continue
			}
			return nil, fmt.Errorf("%s exists and is not a link to a fastvuln binary; move it away first", path)
		}
		installed = append(installed, name)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	for _, name := range installed {
		path := filepath.Join(dir, name)
		tmp := filepath.Join(dir, ".fastvuln-"+name)
		_ = os.Remove(tmp)
		if err := os.Symlink(bin, tmp); err != nil {
			return nil, err
		}
		if err := os.Rename(tmp, path); err != nil { // atomic: no moment without a shim
			_ = os.Remove(tmp)
			return nil, err
		}
	}
	return installed, nil
}

// uninstallShims removes the links it owns and leaves everything else; it
// returns the names removed.
func uninstallShims(dir string) ([]string, error) {
	removed := make([]string, 0, len(shimOrder))
	for _, name := range shimOrder {
		path := filepath.Join(dir, name)
		if !ownedShim(path) {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, err
		}
		removed = append(removed, name)
	}
	_ = os.Remove(dir) // only when empty
	return removed, nil
}
