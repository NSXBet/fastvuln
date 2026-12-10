package main

import (
	"bytes"
	"embed"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/template"
)

// Native install hooks: the package manager calls fastvuln before it
// fetches anything. Bun has its security scanner (@nsxbet/fastvuln-bun-scanner);
// pnpm gets a global pnpmfile and Poetry a plugin, both written here from
// files embedded in the binary, with the binary's path filled in.

//go:embed hooks/pnpmfile.cjs hooks/poetry/fastvuln_poetry.py hooks/poetry/pyproject.toml
var hookFiles embed.FS

func hook(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 || (args[0] != "install" && args[0] != "uninstall" && args[0] != "print") || (args[1] != "pnpm" && args[1] != "poetry") {
		fmt.Fprintln(stderr, "usage: fastvuln hook <install|uninstall|print> <pnpm|poetry> [--force]")
		return 2
	}
	action, target := args[0], args[1]
	fs := flag.NewFlagSet("hook "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	force := fs.Bool("force", false, "pnpm: replace a global pnpmfile pnpm already has")
	jsonOut := fs.Bool("json", false, "print what was done as JSON on stdout")
	if code, ok := parseFlags(fs, args[2:]); !ok {
		return code
	}
	cfg, err := os.UserConfigDir()
	if err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	dir := filepath.Join(cfg, "fastvuln")
	bin, err := hookBin(action, dir, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	// With --json the hook that `print` writes becomes a field of the result.
	out, path := stdout, filepath.Join(dir, "pnpmfile.cjs")
	var content bytes.Buffer
	if *jsonOut {
		out = &content
	}
	var code int
	if target == "pnpm" {
		code = hookPnpm(action, bin, dir, *force, out, stderr)
	} else {
		path = filepath.Join(dir, "poetry-plugin")
		code = hookPoetry(action, bin, dir, out, stderr)
	}
	if *jsonOut && code == 0 {
		writeJSON(stdout, hookResult{Action: action, Target: target, Path: path, Bin: bin, Content: content.String()})
	}
	return code
}

// hookResult is what `hook --json` prints: where the hook lives, the binary
// it runs, and for `print` the hook itself.
type hookResult struct {
	Action  string `json:"action"`
	Target  string `json:"target"`
	Path    string `json:"path"`
	Bin     string `json:"bin"`
	Content string `json:"content,omitempty"`
}

// hookBin is the binary a hook is written to run: pinned to a path that
// lasts when installing, the executable itself when only printing.
func hookBin(action, configDir string, stderr io.Writer) (string, error) {
	if action == "install" {
		return pinnedBin(configDir, stderr)
	}
	bin, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(bin)
}

func hookPnpm(action, bin, dir string, force bool, stdout, stderr io.Writer) int {
	content, err := renderHook("hooks/pnpmfile.cjs", bin, jsString)
	if err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	if action == "print" {
		fmt.Fprint(stdout, content)
		return 0
	}
	path := filepath.Join(dir, "pnpmfile.cjs")
	current := commandOutput("pnpm", "config", "get", "--global", "global-pnpmfile")
	if action == "uninstall" {
		if current == path {
			_ = run(stderr, "pnpm", "config", "delete", "--global", "global-pnpmfile")
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(stderr, "hook: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "removed the pnpm hook (%s)\n", path)
		return 0
	}
	if current != "" && current != "undefined" && current != path && !force {
		fmt.Fprintf(stderr, "hook: pnpm already loads a global pnpmfile (%s); merge its hooks with `fastvuln hook print pnpm`, or replace it with --force\n", current)
		return 1
	}
	if err := writeFiles(map[string]string{path: content}); err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	if _, err := exec.LookPath("pnpm"); err != nil {
		fmt.Fprintf(stderr, "wrote %s; pnpm is not on PATH: run `pnpm config set --global global-pnpmfile %s` where it is\n", path, path)
		return 0
	}
	if err := run(stderr, "pnpm", "config", "set", "--global", "global-pnpmfile", path); err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "pnpm now checks every package with fastvuln before installing it (%s)\n", path)
	return 0
}

func hookPoetry(action, bin, dir string, stdout, stderr io.Writer) int {
	plugin, err := renderHook("hooks/poetry/fastvuln_poetry.py", bin, pyString)
	if err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	if action == "print" {
		fmt.Fprint(stdout, plugin)
		return 0
	}
	pkgDir := filepath.Join(dir, "poetry-plugin")
	if _, err := exec.LookPath("poetry"); err != nil && action == "install" {
		fmt.Fprintln(stderr, "hook: poetry is not on PATH")
		return 1
	}
	installed := strings.Contains(commandOutput("poetry", "self", "show", "plugins"), "fastvuln-poetry")
	if installed {
		// Remove first: a new binary path means a new plugin build.
		if err := run(stderr, "poetry", "self", "remove", "fastvuln-poetry"); err != nil && action == "uninstall" {
			fmt.Fprintf(stderr, "hook: %v\n", err)
			return 1
		}
	}
	if action == "uninstall" {
		_ = os.RemoveAll(pkgDir)
		fmt.Fprintln(stderr, "removed the Poetry plugin")
		return 0
	}
	pyproject, _ := hookFiles.ReadFile("hooks/poetry/pyproject.toml")
	if err := writeFiles(map[string]string{
		filepath.Join(pkgDir, "fastvuln_poetry.py"): plugin,
		filepath.Join(pkgDir, "pyproject.toml"):     string(pyproject),
	}); err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	if err := run(stderr, "poetry", "self", "add", pkgDir); err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	fmt.Fprintln(stderr, "Poetry now checks every package with fastvuln before installing it")
	return 0
}

// renderHook fills the binary path into an embedded hook, quoted for the
// string literal it lands in.
func renderHook(name, bin string, quote func(string) string) (string, error) {
	src, err := hookFiles.ReadFile(name)
	if err != nil {
		return "", err
	}
	t, err := template.New(name).Parse(string(src))
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, struct{ Bin string }{quote(bin)}); err != nil {
		return "", err
	}
	return b.String(), nil
}

// jsString and pyString escape s for a double-quoted string literal.
func jsString(s string) string { return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) }
func pyString(s string) string { return jsString(s) }

func writeFiles(files map[string]string) error {
	for path, content := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func run(stderr io.Writer, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	// The hooks being installed must not check their own installation (a
	// stale or missing database would refuse it).
	cmd.Env = append(packageManagerEnv(), "FASTVULN_HOOK=0")
	cmd.Stdout, cmd.Stderr = stderr, stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// commandOutput runs a command and returns its trimmed output; empty when it
// is missing or fails.
func commandOutput(name string, args ...string) string {
	if _, err := exec.LookPath(name); err != nil {
		return ""
	}
	cmd := exec.Command(name, args...)
	cmd.Env = append(packageManagerEnv(), "FASTVULN_HOOK=0")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
