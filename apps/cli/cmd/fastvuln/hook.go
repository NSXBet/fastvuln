package main

import (
	"bytes"
	_ "embed"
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
// fetches anything. Bun has its security scanner (fastvuln-bun-scanner);
// pnpm a global pnpmfile, written here.

//go:embed hooks/pnpmfile.cjs
var pnpmfileTemplate string

func hook(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 || (args[0] != "install" && args[0] != "uninstall" && args[0] != "print") || args[1] != "pnpm" {
		fmt.Fprintln(stderr, "usage: fastvuln hook <install|uninstall|print> pnpm [--force]")
		return 2
	}
	action := args[0]
	fs := flag.NewFlagSet("hook "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	force := fs.Bool("force", false, "replace a global pnpmfile pnpm already has")
	if code, ok := parseFlags(fs, args[2:]); !ok {
		return code
	}
	bin, err := os.Executable()
	if err == nil {
		bin, err = filepath.EvalSymlinks(bin)
	}
	if err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	content, err := renderPnpmfile(bin)
	if err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	if action == "print" {
		fmt.Fprint(stdout, content)
		return 0
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	path := filepath.Join(dir, "fastvuln", "pnpmfile.cjs")
	current := pnpmConfig(stderr, "get", "--global", "global-pnpmfile")

	if action == "uninstall" {
		if current == path {
			pnpmConfig(stderr, "delete", "--global", "global-pnpmfile")
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(stderr, "hook: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "removed the pnpm hook (%s)\n", path)
		return 0
	}

	if current != "" && current != "undefined" && current != path && !*force {
		fmt.Fprintf(stderr, "hook: pnpm already loads a global pnpmfile (%s); merge its hooks with `fastvuln hook print pnpm`, or replace it with --force\n", current)
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		fmt.Fprintf(stderr, "hook: %v\n", err)
		return 1
	}
	if _, err := exec.LookPath("pnpm"); err != nil {
		fmt.Fprintf(stderr, "wrote %s; pnpm is not on PATH: run `pnpm config set --global global-pnpmfile %s` where it is\n", path, path)
		return 0
	}
	cmd := exec.Command("pnpm", "config", "set", "--global", "global-pnpmfile", path)
	cmd.Stdout, cmd.Stderr = stderr, stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(stderr, "hook: pnpm config set: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "pnpm now checks every package with fastvuln before installing it (%s)\n", path)
	return 0
}

func renderPnpmfile(bin string) (string, error) {
	t, err := template.New("pnpmfile").Delims("{{", "}}").Parse(pnpmfileTemplate)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	// The path is written into a JS string literal.
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(bin)
	if err := t.Execute(&b, struct{ Bin string }{esc}); err != nil {
		return "", err
	}
	return b.String(), nil
}

// pnpmConfig runs `pnpm config <args>` and returns its trimmed output;
// empty when pnpm is missing or fails.
func pnpmConfig(stderr io.Writer, args ...string) string {
	if _, err := exec.LookPath("pnpm"); err != nil {
		return ""
	}
	out, err := exec.Command("pnpm", append([]string{"config"}, args...)...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
