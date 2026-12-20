package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"text/template"
)

// Native install hooks: the package manager calls fastvuln before it
// fetches anything. Bun has its security scanner (@nsxbet/fastvuln-bun-scanner);
// pnpm gets a global pnpmfile, Poetry and Composer a plugin, all written here
// from files embedded in the binary, with the binary's path filled in.

//go:embed hooks/pnpmfile.cjs hooks/poetry/fastvuln_poetry.py hooks/poetry/pyproject.toml hooks/composer/FastvulnPlugin.php hooks/composer/composer.json
var hookFiles embed.FS

func hook(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 || (args[0] != "install" && args[0] != "uninstall" && args[0] != "print") || (args[1] != "pnpm" && args[1] != "poetry" && args[1] != "composer") {
		fmt.Fprintln(stderr, "usage: fastvuln hook <install|uninstall|print> <pnpm|poetry|composer> [--force]")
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
	switch target {
	case "pnpm":
		code = hookPnpm(action, bin, dir, *force, out, stderr)
	case "poetry":
		path = filepath.Join(dir, "poetry-plugin")
		code = hookPoetry(action, bin, dir, out, stderr)
	case "composer":
		path = filepath.Join(dir, "composer-plugin")
		code = hookComposer(action, bin, dir, out, stderr)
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
	files, err := pnpmConfigFiles()
	if err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	if action == "uninstall" {
		for _, f := range files {
			if readPnpmSetting(f) == path {
				if err := writePnpmSetting(f, ""); err != nil {
					fmt.Fprintf(stderr, "hook: %v\n", err)
					return 1
				}
			}
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(stderr, "hook: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "removed the pnpm hook (%s)\n", path)
		return 0
	}
	for _, f := range files {
		if current := readPnpmSetting(f); current != "" && current != path && !force {
			fmt.Fprintf(stderr, "hook: pnpm already loads a global pnpmfile (%s, set in %s); merge its hooks with `fastvuln hook print pnpm`, or replace it with --force\n", current, f[0])
			return 1
		}
	}
	if err := writeFiles(map[string]string{path: content}); err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	for _, f := range files {
		if err := writePnpmSetting(f, path); err != nil {
			fmt.Fprintf(stderr, "hook: %v\n", err)
			return 1
		}
	}
	fmt.Fprintf(stderr, "pnpm now checks every package with fastvuln before installing it (%s)\n", path)
	return 0
}

// pnpmConfigFiles are the global files pnpm reads global-pnpmfile from, as
// {path, key, separator}: pnpm 10 reads only rc, pnpm 11+ only config.yaml,
// so whichever pnpm a project runs (Corepack may pin an older one) sees it.
// The directory is resolved the way pnpm's getConfigDir does.
func pnpmConfigFiles() ([][3]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(home, ".config", "pnpm")
	switch xdg, local := os.Getenv("XDG_CONFIG_HOME"), os.Getenv("LOCALAPPDATA"); {
	case xdg != "":
		dir = filepath.Join(xdg, "pnpm")
	case runtime.GOOS == "darwin":
		dir = filepath.Join(home, "Library", "Preferences", "pnpm")
	case runtime.GOOS == "windows" && local != "":
		dir = filepath.Join(local, "pnpm", "config")
	}
	return [][3]string{
		{filepath.Join(dir, "rc"), "global-pnpmfile", "="},
		{filepath.Join(dir, "config.yaml"), "globalPnpmfile", ":"},
	}, nil
}

// readPnpmSetting returns the pnpmfile a pnpm config file sets; empty when
// none (or the file is missing).
func readPnpmSetting(f [3]string) string {
	data, _ := os.ReadFile(f[0])
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := pnpmSettingLine(line, f); ok {
			if v, err := strconv.Unquote(value); err == nil {
				return v
			}
			return strings.Trim(value, `'"`)
		}
	}
	return ""
}

// writePnpmSetting sets the pnpmfile in a pnpm config file, or removes it
// when value is empty, keeping every other line as it was.
func writePnpmSetting(f [3]string, value string) error {
	data, err := os.ReadFile(f[0])
	if os.IsNotExist(err) && value == "" {
		return nil
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	var out strings.Builder
	for _, line := range strings.SplitAfter(string(data), "\n") {
		if _, ok := pnpmSettingLine(line, f); line != "" && !ok {
			out.WriteString(line)
			if !strings.HasSuffix(line, "\n") {
				out.WriteString("\n")
			}
		}
	}
	if value != "" {
		if f[2] == ":" {
			value = " " + strconv.Quote(value) // YAML: a JSON string is a valid scalar
		}
		out.WriteString(f[1] + f[2] + value + "\n")
	}
	return writeFiles(map[string]string{f[0]: out.String()})
}

// pnpmSettingLine reports whether line is the top-level pnpmfile setting of
// f, and its raw value.
func pnpmSettingLine(line string, f [3]string) (string, bool) {
	rest, ok := strings.CutPrefix(line, f[1])
	if !ok {
		return "", false
	}
	rest, ok = strings.CutPrefix(strings.TrimLeft(rest, " \t"), f[2])
	return strings.TrimSpace(rest), ok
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

const composerPackage = "nsxbet/fastvuln-composer"

func hookComposer(action, bin, dir string, stdout, stderr io.Writer) int {
	plugin, err := renderHook("hooks/composer/FastvulnPlugin.php", bin, phpString)
	if err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	if action == "print" {
		fmt.Fprint(stdout, plugin)
		return 0
	}
	pkgDir := filepath.Join(dir, "composer-plugin")
	_, missing := exec.LookPath("composer")
	if missing != nil && action == "install" {
		fmt.Fprintln(stderr, "hook: composer is not on PATH")
		return 1
	}
	installed := commandOutput("composer", "global", "show", "--no-interaction", composerPackage) != ""
	var steps [][]string
	if action == "uninstall" {
		if installed {
			steps = append(steps, []string{"remove", composerPackage})
		}
		if missing == nil {
			// Also after an install that stopped halfway: the settings come first.
			steps = append(steps,
				[]string{"config", "--unset", "repositories.fastvuln"},
				[]string{"config", "--unset", "allow-plugins." + composerPackage})
		}
	} else {
		manifest, _ := hookFiles.ReadFile("hooks/composer/composer.json")
		repo, err := json.Marshal(map[string]any{"type": "path", "url": pkgDir, "options": map[string]bool{"symlink": false}})
		if err == nil {
			err = writeFiles(map[string]string{
				filepath.Join(pkgDir, "FastvulnPlugin.php"): plugin,
				filepath.Join(pkgDir, "composer.json"):      string(manifest),
			})
		}
		if err != nil {
			fmt.Fprintf(stderr, "hook: %v\n", err)
			return 1
		}
		steps = [][]string{
			{"config", "repositories.fastvuln", string(repo)},
			{"config", "allow-plugins." + composerPackage, "true"},
			{"require", composerPackage + ":1.0.0"},
		}
		if installed {
			// Same version, maybe a new binary path: Composer sees no change.
			steps = append(steps, []string{"reinstall", composerPackage})
		}
	}
	for _, step := range steps {
		if err := run(stderr, "composer", append([]string{"global", "--no-interaction"}, step...)...); err != nil {
			fmt.Fprintf(stderr, "hook: %v\n", err)
			return 1
		}
	}
	if action == "uninstall" {
		_ = os.RemoveAll(pkgDir)
		fmt.Fprintln(stderr, "removed the Composer plugin")
		return 0
	}
	fmt.Fprintln(stderr, "Composer now checks every package with fastvuln before installing it")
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

// phpString also escapes $, which starts a variable in a PHP string.
func phpString(s string) string { return strings.ReplaceAll(jsString(s), "$", `\$`) }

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
