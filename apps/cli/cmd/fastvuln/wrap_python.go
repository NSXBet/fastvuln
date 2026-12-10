package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
)

const allowSourceBuild = "FASTVULN_ALLOW_SOURCE_BUILD"

type pythonInput int

const (
	pythonRequirements pythonInput = iota
	pythonRequirementFiles
	pythonProject
)

type pythonInstall struct {
	args        []string
	allowSource bool
}

func sourceRefusal(reason string) error {
	return fmt.Errorf("%s: a source build could run package code before the check; set %s=1 only if you trust the source", reason, allowSourceBuild)
}

func pythonWrapperRefusal(reason string) error {
	return fmt.Errorf("%s; set FASTVULN_HOOK=0 to run without the check", reason)
}

func (p *pythonInstall) resolveError(err error) error {
	if p.allowSource {
		return err
	}
	return fmt.Errorf("binary-only resolution failed: %w\n%w", err, sourceRefusal("if no compatible wheel is available, fastvuln will not build from source"))
}

func planPython(tool string, args, rest []string, dir string, mode pythonInput) (*pythonInstall, error) {
	if os.Getenv(allowSourceBuild) == "1" {
		return &pythonInstall{args: args, allowSource: true}, nil
	}
	seen := make(map[string]bool)
	if mode != pythonProject {
		if err := checkPythonArgs(tool, rest, dir, mode, seen); err != nil {
			return nil, err
		}
	}
	for _, variable := range pythonInputEnv[tool] {
		for _, path := range strings.Fields(os.Getenv(variable)) {
			if err := checkRequirements(tool, dir, path, seen); err != nil {
				return nil, err
			}
		}
	}

	i := len(args) - len(rest)
	var flags []string
	if !slices.Contains(rest, "--no-build") {
		flags = []string{"--no-build"}
	}
	if tool == "pip" {
		// pip merges per-package format options from args and config. Clear
		// source preferences before selecting wheels for every package.
		i = len(args)
		if end := slices.Index(rest, "--"); end >= 0 {
			i -= len(rest) - end
		}
		flags = []string{"--no-binary=:none:", "--only-binary=:all:"}
	}
	return &pythonInstall{args: slices.Insert(slices.Clone(args), i, flags...)}, nil
}

var pythonInputEnv = map[string][]string{
	"uv": {"UV_CONSTRAINT", "UV_OVERRIDE"},
}

var pythonFileFlags = []string{"-r", "--requirement", "--requirements", "-c", "--constraint", "--constraints", "--override", "--overrides"}

var pythonOptionValues = []string{
	"-i", "--index-url", "--extra-index-url", "--index", "--default-index", "-f", "--find-links", "--trusted-host", "--allow-insecure-host",
	"--no-binary", "--only-binary", "--no-binary-package", "--no-build-package", "--config-settings", "--config-settings-package", "-C",
	"--target", "-t", "--prefix", "--root", "--src", "--platform", "--python-version", "--python-platform", "--implementation", "--abi",
	"--upgrade-strategy", "--report", "--build-constraint", "--build-constraints", "--group", "--marker", "-m", "--no-install-package", "--bounds",
}

func checkPythonArgs(tool string, args []string, dir string, mode pythonInput, seen map[string]bool) error {
	values := slices.Concat(pythonFileFlags, pythonOptionValues, uvValueFlags)
	if tool == "pip" {
		values = slices.Concat(pipGlobalValues, pipInstallValues, pipRequirementFlags)
	}
	positionalOnly := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !positionalOnly && arg == "--" {
			positionalOnly = true
			continue
		}
		if !positionalOnly && strings.HasPrefix(arg, "-") && arg != "-" {
			key, value, hasValue := pythonToolOption(tool, arg)
			if key == "-e" || key == "--editable" {
				return sourceRefusal("editable requirement refused")
			}
			if !hasValue && slices.Contains(values, key) && i+1 < len(args) {
				i++
				value = args[i]
			}
			if slices.Contains(pythonFileFlags, key) {
				if err := checkRequirements(tool, dir, value, seen); err != nil {
					return err
				}
			}
			continue
		}
		if mode == pythonRequirementFiles {
			if err := checkRequirements(tool, dir, arg, seen); err != nil {
				return err
			}
		} else if err := checkRegistryRequirement(arg); err != nil {
			return err
		}
	}
	return nil
}

func pythonOption(arg string) (string, string, bool) {
	if len(arg) > 2 && !strings.HasPrefix(arg, "--") {
		return arg[:2], strings.TrimPrefix(arg[2:], "="), true
	}
	return strings.Cut(arg, "=")
}

func pythonToolOption(tool, arg string) (string, string, bool) {
	if tool == "pip" && len(arg) > 2 && !strings.HasPrefix(arg, "--") {
		// optparse takes the entire suffix as the value, including a leading =.
		return arg[:2], arg[2:], true
	}
	return pythonOption(arg)
}

var registryRequirement = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?(?:\s*\[[a-zA-Z0-9._,\s-]+\])?\s*(?:[!<>=~(]|$)`)

func checkRegistryRequirement(input string) error {
	spec, _, _ := strings.Cut(input, ";")
	if !registryRequirement.MatchString(strings.TrimSpace(spec)) || strings.ContainsAny(spec, "@:/\\") {
		return sourceRefusal("direct or unsupported requirement refused")
	}
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(spec))) {
	case ".whl", ".zip", ".gz", ".bz2", ".xz", ".tgz", ".tar", ".tbz", ".txz", ".tlz", ".lz", ".lzma":
		if !strings.ContainsAny(spec, "!<>=~(") {
			return sourceRefusal("direct archive requirement refused")
		}
	}
	return nil
}

var (
	requirementComment = regexp.MustCompile(`(^|\s)#.*$`)
	requirementEnv     = regexp.MustCompile(`\$\{[A-Z0-9_]+\}`)
	requirementOption  = regexp.MustCompile(`\s+--hash(?:[=\s])`)
	requirementCoding  = regexp.MustCompile(`^#.*coding[:=]\s*([-\w.]+)`)
)

func checkRequirements(tool, dir, path string, seen map[string]bool) error {
	return walkRequirementLines(dir, path, seen, func(dir, line string) error {
		return checkRequirementLine(tool, dir, line, seen)
	})
}

func walkRequirementLines(dir, path string, seen map[string]bool, visit func(dir, line string) error) error {
	// Inspect included local files before the resolver can read them.
	if path == "" || path == "-" || strings.Contains(path, "://") || strings.HasPrefix(path, "file:") {
		return sourceRefusal("requirements must be in an inspectable local file")
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	includeDir := filepath.Dir(path)
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("read requirements: %w", err)
	}
	if seen[path] {
		return fmt.Errorf("cyclic requirements include: %s", path)
	}
	seen[path] = true
	defer delete(seen, path)
	stat, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !stat.Mode().IsRegular() {
		return sourceRefusal("requirements must be in an inspectable local file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !utf8.Valid(data) || strings.Contains(string(data), "\x00") {
		return sourceRefusal("binary-only mode requires UTF-8 requirements")
	}
	content := strings.TrimPrefix(string(data), "\uFEFF")
	content = strings.ReplaceAll(strings.ReplaceAll(content, "\r\n", "\n"), "\r", "\n")
	lines := strings.SplitN(content, "\n", 3)
	for _, line := range lines[:min(2, len(lines))] {
		if enc := requirementCoding.FindStringSubmatch(line); len(enc) > 0 && !strings.EqualFold(enc[1], "utf-8") {
			return sourceRefusal("binary-only mode requires UTF-8 requirements")
		}
	}
	var continued string
	for _, line := range strings.Split(content, "\n") {
		if strings.HasSuffix(line, "\\") && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			continued += strings.TrimSuffix(line, "\\")
			continue
		}
		line = strings.TrimSpace(requirementComment.ReplaceAllString(continued+line, ""))
		continued = ""
		if line == "" {
			continue
		}
		line = requirementEnv.ReplaceAllStringFunc(line, func(v string) string {
			return os.Getenv(v[2 : len(v)-1])
		})
		if err := visit(includeDir, strings.TrimSpace(line)); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	if continued != "" {
		return sourceRefusal("unfinished requirements continuation")
	}
	return nil
}

func checkRequirementLine(tool, dir, line string, seen map[string]bool) error {
	if !strings.HasPrefix(line, "-") {
		if option := requirementOption.FindStringIndex(line); option != nil {
			line = line[:option[0]]
		}
		return checkRegistryRequirement(line)
	}
	first, value, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
	key, inline, hasValue := pythonToolOption(tool, first)
	if hasValue {
		if strings.TrimSpace(value) != "" {
			return sourceRefusal("use one option per requirements line")
		}
		value = inline
	}
	value = strings.TrimSpace(value)
	// Do not let the native parser interpret a second option we did not inspect.
	if strings.ContainsAny(value, " \t'\"\\") {
		return sourceRefusal("use one unquoted value per requirements option")
	}
	switch {
	case slices.Contains(pythonFileFlags, key):
		return checkRequirements(tool, dir, value, seen)
	case tool == "pip" && key == "--cert":
		return pipRequirementsCertError()
	case slices.Contains([]string{"--no-index", "--require-hashes", "--pre"}, key) && value == "":
		return nil
	case slices.Contains([]string{"--index-url", "-i", "--extra-index-url", "--find-links", "-f", "--trusted-host"}, key) && value != "":
		return nil
	default:
		return sourceRefusal("unsupported requirements option " + key)
	}
}

func checkUvLockSources(path string, selected map[string]bool) error {
	var lock struct {
		Package []struct {
			Name    string
			Version string
			Source  map[string]string
			SDist   map[string]any
			Wheels  []map[string]any
		}
	}
	if _, err := toml.DecodeFile(path, &lock); err != nil {
		return fmt.Errorf("read uv lock sources: %w", err)
	}
	found := make(map[string]bool, len(selected))
	for _, pkg := range lock.Package {
		key := pythonPackageKey(pkg.Name, pkg.Version)
		if selected != nil && !selected[key] {
			continue
		}
		found[key] = true
		for kind := range pkg.Source {
			if kind != "registry" && kind != "virtual" {
				return sourceRefusal(fmt.Sprintf("direct source for %s refused", pkg.Name))
			}
		}
		if len(pkg.SDist) > 0 && len(pkg.Wheels) == 0 {
			return sourceRefusal(fmt.Sprintf("no wheel for %s; source distribution refused", pkg.Name))
		}
	}
	for key := range selected {
		if !found[key] {
			return fmt.Errorf("uv dry-run package %s is missing from the lockfile", key)
		}
	}
	return nil
}
