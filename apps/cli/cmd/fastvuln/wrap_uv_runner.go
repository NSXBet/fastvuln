package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/NSXBet/fastvuln/apps/cli/internal/installproxy"
	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

type uvRunnerArgs struct {
	specs, args, globals, resolver                []string
	bin, python                                   string
	overlay, noProject, noSync, refresh, isolated bool
	allowSource, noBuild, noConfig                bool
}

func pairedUv(bin string) string {
	return filepath.Join(filepath.Dir(bin), "uv"+filepath.Ext(bin))
}

func uvToolGlobals(args, rest, child []string) []string {
	return slices.Concat(args[:len(args)-len(rest)-1], rest[:len(rest)-len(child)-1])
}

func uvHasOverlay(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") {
			return false
		}
		key, _, inline := strings.Cut(arg, "=")
		if key == "--with" || key == "-w" || strings.HasPrefix(key, "-w") && !strings.HasPrefix(key, "--") {
			return true
		}
		if !inline && slices.Contains(uvRunValues, key) {
			i++
		}
	}
	return false
}

var uvRunnerValues = strings.Fields("--index --index-url -i --default-index --extra-index-url --index-strategy --exclude-newer --exclude-newer-package --resolution --prerelease --fork-strategy --cache-dir --allow-insecure-host --refresh-package --upgrade-package -P")
var uvRunnerSwitches = strings.Fields("--offline --no-cache -n --no-config --no-progress --system-certs --native-tls --no-build --no-python-downloads --managed-python --no-managed-python --refresh --upgrade -U --no-index")

func parseUvRunner(global, args []string, overlay bool) (uvRunnerArgs, error) {
	p := uvRunnerArgs{overlay: overlay}
	var primary string
	opts := slices.Concat(global, args)
	for i := 0; i < len(opts); i++ {
		a := opts[i]
		if a == "--" {
			i++
			if len(opts) <= i {
				break
			}
			a = opts[i]
		} else if strings.HasPrefix(a, "-") {
			key, value, inline := strings.Cut(a, "=")
			switch {
			case key == "--from" || key == "--with" || key == "-w" || key == "--python" || key == "-p" || slices.Contains(uvRunnerValues, key):
				if !inline {
					i++
					if i >= len(opts) || strings.HasPrefix(opts[i], "-") {
						return p, runnerRefusal("missing uv runner option value for " + key)
					}
					value = opts[i]
				}
				switch key {
				case "--from":
					if overlay || primary != "" {
						return p, runnerRefusal("ambiguous uv runner --from package")
					}
					primary = value
				case "--with", "-w":
					p.specs = append(p.specs, splitUvRunnerWith(value)...)
				case "--python", "-p":
					p.python = value
				case "--cache-dir", "--allow-insecure-host":
					p.globals = append(p.globals, key+"="+value)
				default:
					p.resolver = append(p.resolver, key+"="+value)
					if key == "--refresh-package" || key == "--upgrade-package" || key == "-P" {
						p.refresh = true
					}
				}
			case key == "--no-project" || key == "--no-sync":
				if !overlay {
					return p, runnerRefusal("unsupported uv tool option " + key)
				}
				p.noProject = p.noProject || key == "--no-project"
				p.noSync = p.noSync || key == "--no-sync"
			case key == "--isolated":
				p.isolated = true
			case slices.Contains(uvRunnerSwitches, key) && !inline:
				switch key {
				case "--offline", "--no-cache", "-n", "--no-progress", "--system-certs", "--native-tls":
					p.globals = append(p.globals, a)
				case "--managed-python", "--no-managed-python":
					p.globals = append(p.globals, a)
				case "--no-build":
					p.noBuild = true
				case "--no-config":
					p.noConfig = true
				case "--no-python-downloads":
					// Applied unconditionally by the preview/replay.
				default:
					p.resolver = append(p.resolver, a)
					p.refresh = p.refresh || key == "--refresh" || key == "--upgrade" || key == "-U"
				}
			case slices.Contains([]string{"--help", "-h", "--version", "-V"}, a):
				if i == len(opts)-1 && primary == "" && len(p.specs) == 0 {
					return uvRunnerArgs{}, nil
				}
				return p, runnerRefusal("ambiguous uv runner help or version option")
			case slices.Contains([]string{"--quiet", "-q", "-qq", "--verbose", "-v", "-vv"}, a):
				// Preview output is captured.
			default:
				return p, runnerRefusal("cannot verify uv runner option " + key)
			}
			continue
		}
		p.bin, p.args = a, opts[i+1:]
		break
	}
	if p.bin == "" {
		return p, runnerRefusal("uv runner requires a checked executable")
	}
	if !overlay {
		if tool, v, ok := strings.Cut(p.bin, "@"); ok {
			if primary != "" {
				return p, runnerRefusal("ambiguous uv runner version")
			}
			p.bin, primary = tool, tool+"=="+v
			if v == "latest" {
				primary, p.refresh = tool, true
			}
		}
		if primary == "" {
			primary = p.bin
		}
		p.specs = append([]string{primary}, p.specs...)
	}
	if !runnerBinName.MatchString(p.bin) || len(p.specs) == 0 {
		return p, runnerRefusal("cannot identify a checked uv runner executable")
	}
	p.allowSource = os.Getenv(allowSourceBuild) == "1" && !p.noBuild && !on(os.Getenv("UV_NO_BUILD"))
	for _, spec := range p.specs {
		if strings.ContainsAny(spec, "\r\n\x00") {
			return p, runnerRefusal("invalid multiline uv runner requirement")
		}
		if err := checkRegistryRequirement(spec); err != nil {
			if os.Getenv(allowSourceBuild) == "1" {
				return p, runnerRefusal("cannot bind this opt-in source to a verified uv runner executable")
			}
			return p, err
		}
	}
	return p, nil
}

func splitUvRunnerWith(value string) []string {
	var inputs []string
	start, depth, quote := 0, 0, rune(0)
	for i, ch := range value {
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '\'' || ch == '"':
			quote = ch
		case ch == '[':
			depth++
		case ch == ']':
			depth--
		case ch == ',' && depth == 0:
			next := strings.TrimSpace(value[i+1:])
			if next != "" && strings.ContainsRune("<>=!~", rune(next[0])) {
				continue
			}
			inputs = append(inputs, strings.TrimSpace(value[start:i]))
			start = i + 1
		}
	}
	return append(inputs, strings.TrimSpace(value[start:]))
}

type uvRunnerWheel struct {
	URL    string
	Hashes map[string]string
}

type uvRunnerPackage struct {
	Name, Version, Marker   string
	Wheels                  []uvRunnerWheel
	SDist                   *uvRunnerWheel `toml:"sdist"`
	Archive, Directory, VCS map[string]any
}

func readUvRunnerLock(file string, registry *runnerRegistry, allowSource bool) ([]uvRunnerPackage, []fastvuln.Query, error) {
	var lock struct {
		Version  string `toml:"lock-version"`
		Packages []uvRunnerPackage
	}
	if _, err := toml.DecodeFile(file, &lock); err != nil || lock.Version != "1.0" || len(lock.Packages) == 0 {
		return nil, nil, runnerRefusal("cannot read the complete uv runner lock")
	}
	queries := make([]fastvuln.Query, 0, len(lock.Packages))
	for _, p := range lock.Packages {
		// A non-universal compile includes only packages selected for this
		// interpreter, but uv preserves their original markers in pylock.
		if p.Name == "" || p.Version == "" || len(p.Wheels) == 0 && (!allowSource || p.SDist == nil) ||
			p.Archive != nil || p.Directory != nil || p.VCS != nil {
			return nil, nil, sourceRefusal("uv runner did not resolve an exact registry wheel closure")
		}
		archives := p.Wheels
		if allowSource && p.SDist != nil {
			archives = append(slices.Clone(archives), *p.SDist)
		}
		for _, w := range archives {
			hash, err := hex.DecodeString(w.Hashes["sha256"])
			if err != nil || len(hash) != 32 || !registry.allows(w.URL) {
				return nil, nil, runnerRefusal("uv runner resolved an unverified archive or registry origin")
			}
		}
		queries = append(queries, fastvuln.Query{Ecosystem: "PyPI", Name: p.Name, Version: p.Version})
	}
	return lock.Packages, queries, nil
}

func planUvRunner(uv string, globals, args []string, overlay bool) (*installPlan, error) {
	p, err := parseUvRunner(globals, args, overlay)
	if err != nil || p.bin == "" {
		return nil, err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	var project string
	if overlay {
		if err := checkUvRunScript(cwd, nil, append([]string{p.bin}, p.args...)); err != nil {
			return nil, err
		}
		if !p.noProject && !on(os.Getenv("UV_NO_PROJECT")) {
			project = findUp(cwd, "pyproject.toml")
			if project == "" || !exists(filepath.Join(project, "uv.lock")) {
				return nil, pythonWrapperRefusal("uv run extra requirements are not checked without a project lock; use fastvuln uv add PACKAGE or --no-project")
			}
			if p.refresh || p.isolated || os.Getenv("UV_PROJECT_ENVIRONMENT") != "" ||
				findUp(filepath.Dir(project), "pyproject.toml") != "" {
				return nil, runnerRefusal("cannot verify uv project runner workspace, environment or resolver options")
			}
			p.noSync = p.noSync || on(os.Getenv("UV_NO_SYNC"))
		}
	}
	runner := &checkedRunner{}
	plan := &installPlan{ecosystem: "PyPI", runner: runner}
	if p.allowSource {
		plan.python = &pythonInstall{allowSource: true}
	}
	plan.resolve = func(ctx context.Context, env []string) ([]fastvuln.Query, error) {
		env = resolutionEnv(env)
		indexes, err := uvRunnerIndexes(cwd, p, env)
		if err != nil {
			return nil, err
		}
		registry, err := openRunnerRegistry(env, installproxy.ToolConfig{}, indexes)
		if err != nil {
			return nil, err
		}
		defer registry.close()
		previewEnv := runnerEnv(slices.Clone(registry.env), "UV_PYTHON_DOWNLOADS", "never")
		if !p.allowSource {
			previewEnv = uvNoBuildEnv(previewEnv)
		}
		interpreter, err := uvRunnerInterpreter(ctx, uv, p, project, previewEnv)
		if err != nil {
			return nil, err
		}
		var base []fastvuln.Query
		if project != "" {
			base, err = uvRunnerBaseQueries(ctx, uv, p, project, interpreter, previewEnv, registry)
			if err != nil {
				return nil, err
			}
			if uvRunnerBaseSatisfies(base, p.specs) {
				runner.launch = func(ctx context.Context, env []string) (runnerCommand, error) {
					venv, err := uvRunnerSyncBase(ctx, uv, p, project, interpreter, env, indexes, base)
					if err != nil {
						return runnerCommand{}, err
					}
					tree, err := uvRunnerTree(venv, p, nil)
					if err != nil {
						return runnerCommand{}, err
					}
					return uvRunnerLaunch(tree.bin, venv, p.args)(ctx, env)
				}
				return base, nil
			}
		}
		if !p.overlay && !p.refresh && !p.isolated {
			warm, err := uvExistingRunner(ctx, uv, p, interpreter, previewEnv)
			if err != nil {
				return nil, err
			}
			if warm.bin != "" {
				runner.launch = uvRunnerLaunch(warm.bin, warm.env, p.args)
				return warm.queries, nil
			}
		}
		runner.dir, err = os.MkdirTemp("", "fastvuln-uv-run-")
		if err != nil {
			return nil, err
		}
		input, lock := filepath.Join(runner.dir, "requirements.txt"), filepath.Join(runner.dir, "pylock.toml")
		if err := os.WriteFile(input, []byte(strings.Join(p.specs, "\n")+"\n"), 0o600); err != nil {
			return nil, err
		}
		compile := append(uvRunnerGlobal(p), "pip", "compile", "--no-sources",
			"--no-python-downloads", "--python", interpreter, "--format=pylock.toml", "--generate-hashes", "--output-file", lock)
		if !p.allowSource {
			compile = append(compile, "--no-build")
		}
		compile = append(append(compile, p.resolver...), input)
		cmd := resolutionCommand(ctx, uv, compile...)
		cmd.Dir = runner.dir
		if err := registry.check(runQuiet(cmd, previewEnv)); err != nil {
			if p.allowSource {
				return nil, fmt.Errorf("uv runner could not resolve the opted-in source: %w", err)
			}
			return nil, (&pythonInstall{}).resolveError(err)
		}
		packages, queries, err := readUvRunnerLock(lock, registry, p.allowSource)
		if err != nil {
			return nil, err
		}
		runner.launch = func(ctx context.Context, env []string) (runnerCommand, error) {
			registry, err := openRunnerRegistry(env, installproxy.ToolConfig{}, indexes)
			if err != nil {
				return runnerCommand{}, err
			}
			defer registry.close()
			stageEnv := runnerEnv(slices.Clone(registry.env), "UV_PYTHON_DOWNLOADS", "never")
			if !p.allowSource {
				stageEnv = uvNoBuildEnv(stageEnv)
			}
			venv := filepath.Join(runner.dir, "environment")
			create := append(uvRunnerGlobal(p), "venv", "--no-python-downloads", "--python", interpreter, venv)
			if err := runQuiet(resolutionCommand(ctx, uv, create...), stageEnv); err != nil {
				return runnerCommand{}, err
			}
			sync := append(uvRunnerGlobal(p), "pip", "sync", "--no-index", "--require-hashes",
				"--no-python-downloads", "--python", filepath.Join(venv, "bin", "python"), lock)
			if !p.allowSource {
				sync = append(sync, "--no-build")
			}
			if err := registry.check(runQuiet(resolutionCommand(ctx, uv, sync...), stageEnv)); err != nil {
				return runnerCommand{}, err
			}
			tree, err := uvRunnerTree(venv, p, packages)
			baseLauncher := project != "" && errors.Is(err, errUvRunnerNoLauncher)
			if err != nil && !baseLauncher {
				return runnerCommand{}, err
			}
			bin, args := tree.bin, p.args
			if project != "" {
				baseVenv, err := uvRunnerSyncBase(ctx, uv, p, project, interpreter, env, indexes, base)
				if err != nil {
					return runnerCommand{}, err
				}
				if err := uvRunnerLayerBase(venv, baseVenv); err != nil {
					return runnerCommand{}, err
				}
				if baseLauncher {
					baseTree, err := uvRunnerTree(baseVenv, p, nil)
					if err != nil {
						return runnerCommand{}, err
					}
					// Executing the base script directly would use its base
					// shebang. Run the verified script on the overlay Python.
					bin = filepath.Join(venv, "bin", "python")
					args = append([]string{baseTree.bin}, args...)
				}
				env = runnerPath(env, filepath.Join(baseVenv, "bin"))
			}
			return uvRunnerLaunch(bin, venv, args)(ctx, env)
		}
		return slices.Concat(base, queries), nil
	}
	return plan, nil
}

func uvRunnerGlobal(p uvRunnerArgs) []string {
	return append([]string{"--no-config", "--no-progress"}, p.globals...)
}

func uvRunnerInterpreter(ctx context.Context, uv string, p uvRunnerArgs, project string, env []string) (string, error) {
	if project != "" && p.python == "" {
		path := filepath.Join(project, ".venv", "bin", "python")
		if exists(path) {
			return filepath.EvalSymlinks(path)
		}
	}
	args := append(uvRunnerGlobal(p), "python", "find", "--system", "--no-python-downloads")
	if p.python != "" {
		args = append(args, p.python)
	}
	cmd := resolutionCommand(ctx, uv, args...)
	cmd.Env = env
	data, err := cmd.Output()
	path := strings.TrimSpace(string(data))
	if err != nil || !filepath.IsAbs(path) || strings.ContainsAny(path, "\r\n") {
		return "", runnerRefusal("cannot select an installed Python interpreter for the uv runner")
	}
	return filepath.EvalSymlinks(path)
}

func uvRunnerIndexes(cwd string, p uvRunnerArgs, env []string) ([]string, error) {
	e := installproxy.Env(env)
	for _, key := range []string{"UV_FIND_LINKS", "UV_CONSTRAINT", "UV_OVERRIDE", "UV_EXCLUDE", "UV_BUILD_CONSTRAINT", "UV_CONFIG_FILE", "UV_PYTHON_PLATFORM", "UV_PROJECT", "UV_WORKING_DIR", "UV_NO_BINARY", "UV_NO_BINARY_PACKAGE"} {
		if e.Get(key) != "" {
			return nil, runnerRefusal("cannot verify uv runner input supplied by " + key)
		}
	}
	if !p.noConfig && !on(e.Get("UV_NO_CONFIG")) {
		if err := checkUvRunnerConfig(cwd, p.overlay, e); err != nil {
			return nil, err
		}
	}
	def := e.Get("UV_DEFAULT_INDEX")
	if def == "" {
		def = e.Get("UV_INDEX_URL")
	}
	indexes := slices.Concat(strings.Fields(e.Get("UV_INDEX")), strings.Fields(e.Get("UV_EXTRA_INDEX_URL")))
	for _, arg := range p.resolver {
		key, v, _ := strings.Cut(arg, "=")
		switch key {
		case "--index", "--extra-index-url":
			indexes = append(indexes, v)
		case "--default-index", "--index-url", "-i":
			def = v
		}
	}
	if def == "" {
		def = "https://pypi.org/simple"
		indexes = append(indexes, "https://files.pythonhosted.org")
	}
	indexes = append(indexes, def)
	for i, index := range indexes {
		// uv accepts NAME=URL for named indexes.
		if head, rest, ok := strings.Cut(index, "="); ok && !strings.Contains(head, "://") {
			indexes[i] = rest
		}
	}
	return indexes, nil
}

func checkUvRunnerConfig(cwd string, overlay bool, env installproxy.Env) error {
	user := env.Get("XDG_CONFIG_HOME")
	system := append(filepath.SplitList(env.Get("XDG_CONFIG_DIRS")), "/etc")
	if runtime.GOOS == "windows" {
		user = env.Get("APPDATA")
		system = []string{env.Get("PROGRAMDATA")}
	} else if !filepath.IsAbs(user) {
		if home := env.Get("HOME"); filepath.IsAbs(home) {
			user = filepath.Join(home, ".config")
		}
	}
	// uv takes only the first existing system file, giving XDG
	// directories priority over its system fallback.
	for _, dir := range system {
		if dir == "" {
			continue
		}
		if !filepath.IsAbs(dir) {
			// Unlike XDG_CONFIG_HOME, uv accepts relative XDG_CONFIG_DIRS.
			dir = filepath.Join(cwd, dir)
		}
		found, err := checkUvRunnerConfigFile(filepath.Join(dir, "uv", "uv.toml"), overlay)
		if err != nil {
			return err
		}
		if found {
			break
		}
	}
	if filepath.IsAbs(user) {
		if _, err := checkUvRunnerConfigFile(filepath.Join(user, "uv", "uv.toml"), overlay); err != nil {
			return err
		}
	}
	if !overlay {
		// uvx and uv tool run ignore project-local config, even when
		// invoked from inside a project. uv run --with does not.
		return nil
	}
	if dir := findUp(cwd, "uv.toml"); dir != "" {
		if _, err := checkUvRunnerConfigFile(filepath.Join(dir, "uv.toml"), overlay); err != nil {
			return err
		}
	}
	if dir := findUp(cwd, "pyproject.toml"); dir != "" {
		var config struct{ Tool struct{ Uv map[string]any } }
		if _, err := toml.DecodeFile(filepath.Join(dir, "pyproject.toml"), &config); err != nil {
			return runnerRefusal("cannot read uv runner settings from pyproject.toml")
		}
		return checkUvRunnerConfigKeys(config.Tool.Uv, overlay)
	}
	return nil
}

func checkUvRunnerConfigFile(file string, overlay bool) (bool, error) {
	var config map[string]any
	if _, err := toml.DecodeFile(file, &config); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, runnerRefusal("cannot read uv runner settings from uv.toml")
	}
	return true, checkUvRunnerConfigKeys(config, overlay)
}

func checkUvRunnerConfigKeys(config map[string]any, overlay bool) error {
	for key := range config {
		switch key {
		case "color", "no-progress", "concurrent-downloads", "concurrent-builds", "concurrent-installs", "link-mode", "compile-bytecode":
			continue // Presentation and installation mechanics don't change the selection.
		case "package", "managed", "dev-dependencies", "default-groups":
			if !overlay {
				continue // Project-only settings don't select an isolated tool.
			}
		}
		return runnerRefusal("cannot verify uv runner configuration for " + key + "; pass supported options explicitly with --no-config")
	}
	return nil
}

type uvRunTree struct {
	bin, env string
	queries  []fastvuln.Query
}

var errUvRunnerNoLauncher = runnerRefusal("cannot find a uv console script owner")

func uvRunnerLaunch(bin, venv string, args []string) func(context.Context, []string) (runnerCommand, error) {
	return func(_ context.Context, env []string) (runnerCommand, error) {
		env = runnerPath(env, filepath.Join(venv, "bin"))
		return runnerCommand{path: bin, args: args, env: runnerEnv(env, "VIRTUAL_ENV", venv)}, nil
	}
}

func uvRunnerTree(root string, p uvRunnerArgs, locked []uvRunnerPackage) (uvRunTree, error) {
	result := uvRunTree{env: root}
	selected := make(map[string]string, len(locked))
	for _, pkg := range locked {
		selected[pythonPackageKey(pkg.Name, "")] = pkg.Version
	}
	seen := make(map[string]bool)
	dists, err := filepath.Glob(filepath.Join(root, "lib", "python*", "site-packages", "*.dist-info"))
	if err != nil || len(dists) == 0 {
		return result, runnerRefusal("cannot identify packages in the selected uv environment")
	}
	var owner string
	for _, dist := range dists {
		if _, err := runnerLocalPath(root, dist); err != nil {
			return result, err
		}
		name, version, err := uvMetadata(dist)
		key := pythonPackageKey(name, "")
		if err != nil || seen[key] || locked != nil && selected[key] != version {
			return result, runnerRefusal("installed uv environment differs from its checked lock")
		}
		seen[key] = true
		result.queries = append(result.queries, fastvuln.Query{Ecosystem: "PyPI", Name: name, Version: version})
		if uvEntryPoint(dist, p.bin) {
			if owner != "" {
				return result, runnerRefusal("cannot verify a unique uv console script owner")
			}
			owner = dist
		}
	}
	if locked != nil && len(seen) != len(selected) {
		return result, runnerRefusal("installed uv environment is missing checked packages")
	}
	bin := filepath.Join(root, "bin", p.bin)
	if p.overlay && (p.bin == "python" || p.bin == "python3") {
		if !exists(bin) {
			return result, runnerRefusal("cannot start the selected uv Python interpreter")
		}
		// The venv's Python is a known interpreter symlink. Its argv[0]
		// path inside the venv is required for Python's venv discovery.
		result.bin = bin
		return result, nil
	}
	if owner == "" {
		if _, err := os.Lstat(bin); errors.Is(err, os.ErrNotExist) {
			return result, errUvRunnerNoLauncher
		}
		return result, runnerRefusal("cannot verify a unique uv console script owner")
	}
	result.bin, err = uvVerifyLauncher(root, owner, bin)
	return result, err
}

func uvMetadata(dist string) (name, version string, err error) {
	if _, err := os.Lstat(filepath.Join(dist, "direct_url.json")); !errors.Is(err, os.ErrNotExist) {
		return "", "", runnerRefusal("uv environment contains a direct package")
	}
	f, err := os.Open(filepath.Join(dist, "METADATA"))
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		if s, ok := strings.CutPrefix(line, "Name: "); ok {
			name = strings.TrimSpace(s)
		}
		if s, ok := strings.CutPrefix(line, "Version: "); ok {
			version = strings.TrimSpace(s)
		}
	}
	if err := scanner.Err(); err != nil {
		return "", "", err
	}
	if name == "" || version == "" {
		return "", "", runnerRefusal("uv package metadata lacks an exact identity")
	}
	return name, version, nil
}

func uvEntryPoint(dist, name string) bool {
	data, err := os.ReadFile(filepath.Join(dist, "entry_points.txt"))
	if err != nil {
		return false
	}
	console := false
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			console = line == "[console_scripts]" || line == "[gui_scripts]"
		}
		if key, _, ok := strings.Cut(line, "="); console && ok && strings.TrimSpace(key) == name {
			return true
		}
	}
	return false
}
