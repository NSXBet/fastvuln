package main

import (
	"cmp"
	"context"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/NSXBet/fastvuln/apps/cli/internal/installproxy"
	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

type npmRunnerSettings struct {
	registry, cache, prefix string
	indexes                 []string
	config                  installproxy.ToolConfig
	ignoreScripts           bool
	yes                     *bool
}

func npmRunnerConfig(ctx context.Context, npm, cwd string, flags, env []string) (npmRunnerSettings, error) {
	args := append([]string{"config", "list", "--json", "--logs-max=0", "--update-notifier=false"}, flags...)
	cmd := resolutionCommand(ctx, npm, args...)
	cmd.Dir, cmd.Env = cwd, resolutionEnv(env)
	out, err := cmd.Output()
	if err != nil {
		return npmRunnerSettings{}, runnerRefusal("cannot read effective npm runner configuration")
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(out, &raw) != nil {
		return npmRunnerSettings{}, runnerRefusal("cannot interpret effective npm runner configuration")
	}
	for _, key := range []string{"allow-git", "allow-remote", "allow-directory", "allow-file"} {
		if len(raw[key]) == 0 {
			return npmRunnerSettings{}, runnerRefusal("npm does not support the registry-only runner preview; upgrade npm")
		}
	}
	get := func(key string) string {
		var s string
		_ = json.Unmarshal(raw[key], &s)
		return s
	}
	active := func(key string) bool {
		v := string(raw[key])
		return v != "" && v != "false" && v != "null" && v != "[]" && v != `""`
	}
	for _, key := range []string{"global", "workspace", "workspaces", "package", "call", "script-shell", "cpu", "os", "libc"} {
		if active(key) {
			return npmRunnerSettings{}, runnerRefusal("cannot verify npm runner configuration for " + key)
		}
	}
	for _, kv := range cmd.Env {
		k, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(k, "npm_config_prefix") {
			return npmRunnerSettings{}, runnerRefusal("cannot verify npm runner prefix routing")
		}
	}
	s := npmRunnerSettings{registry: get("registry"), cache: get("cache"), prefix: get("prefix"), ignoreScripts: active("ignore-scripts")}
	if s.cache == "" || s.prefix == "" {
		// The JSON listing omits a value npm would redact, such as a path
		// with a UUID-shaped segment; the long listing prints it redacted.
		if long, err := installproxy.ReadNpmInstallSettings(ctx, installproxy.Env(cmd.Env), cwd, npm, flags); err == nil {
			s.cache, s.prefix = cmp.Or(s.cache, long.Cache), cmp.Or(s.prefix, long.Prefix)
		}
	}
	if get("location") == "global" || s.registry == "" || !filepath.IsAbs(s.cache) || !filepath.IsAbs(s.prefix) {
		return s, runnerRefusal("cannot verify npm runner registry, cache, or prefix")
	}
	_ = json.Unmarshal(raw["yes"], &s.yes)
	s.indexes = []string{s.registry}
	for key := range raw {
		if strings.HasPrefix(key, "@") && strings.HasSuffix(key, ":registry") {
			s.indexes = append(s.indexes, get(key))
		}
	}
	if string(raw["strict-ssl"]) != "true" || active("ca") {
		return s, runnerRefusal("cannot preserve npm runner TLS overrides safely")
	}
	proxy := get("https-proxy")
	if proxy == "" {
		proxy = get("proxy")
	}
	e := installproxy.Env(cmd.Env)
	parent := e.Get(installproxy.ActiveEnv)
	if parent != "" && e.Get("HTTPS_PROXY") == parent {
		// npm deliberately elides the parent proxy's credentials.
		proxy = parent
	} else if proxy == "(protected)" || proxy == "[redacted]" ||
		len(raw["proxy"]) == 0 || len(raw["https-proxy"]) == 0 {
		return s, runnerRefusal("cannot verify npm runner proxy configuration")
	}
	s.config.Proxy = proxy
	if v := get("noproxy"); v != "" {
		s.config.NoProxy, s.config.NoProxySet = v, true
	} else {
		var values []string
		if json.Unmarshal(raw["noproxy"], &values) == nil {
			s.config.NoProxy = strings.Trim(strings.Join(values, ","), ", \t")
			s.config.NoProxySet = s.config.NoProxy != ""
		}
	}
	s.config = (installproxy.Settings{Npm: s.config}).For("npm")
	return s, nil
}

func planNpmRunner(npm, kind string, args []string) (*installPlan, error) {
	input, err := parseNpmRunner(kind, args)
	if err != nil || len(input.specs) == 0 {
		return nil, err
	}
	for _, spec := range input.specs {
		if _, _, err := npmRunnerSpec(spec); err != nil {
			if os.Getenv(allowSourceBuild) == "1" {
				return nil, runnerRefusal("cannot bind this opt-in source to a verified npm runner executable")
			}
			return nil, err
		}
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	runner := &checkedRunner{}
	plan := &installPlan{ecosystem: "npm", runner: runner}
	plan.resolve = func(ctx context.Context, env []string) ([]fastvuln.Query, error) {
		s, err := npmRunnerConfig(ctx, npm, cwd, input.config, packageManagerEnv())
		if err != nil {
			return nil, err
		}
		registry, err := openRunnerRegistry(env, s.config, s.indexes)
		if err != nil {
			return nil, err
		}
		defer registry.close()
		project := npmRunnerProject(cwd)
		var globalBin string
		if input.implicit || kind == "init" {
			globalBin, _, _ = npmRunnerSpec(input.specs[0])
			globalBin = filepath.Base(globalBin)
		} else {
			globalBin = input.bin
		}
		if hasNpmBin(s.prefix, globalBin, true) {
			return nil, runnerRefusal("cannot verify the npm runner's global executable owner")
		}
		if input.bin == "" {
			name, _, _ := npmRunnerSpec(input.specs[0])
			if exists(filepath.Join(s.prefix, "lib", "node_modules", name, "package.json")) {
				return nil, runnerRefusal("cannot verify the npm runner's globally installed package")
			}
		}
		if project != "" {
			plan, match, err := npmExistingRunner(ctx, project, input, registry, false)
			if err != nil {
				return nil, err
			}
			if match {
				runner.launch = npmRunnerLaunch(plan.bin, project, input.child)
				return plan.queries, nil
			}
		}
		warm, err := npmRunnerCache(ctx, s.cache, input.specs, registry.env)
		if err != nil {
			return nil, err
		}
		if warm != "" {
			plan, match, err := npmExistingRunner(ctx, warm, input, registry, true)
			if err != nil {
				return nil, err
			}
			if match {
				runner.launch = npmRunnerLaunch(plan.bin, warm, input.child)
				return plan.queries, nil
			}
		}
		if input.yes == nil {
			input.yes = s.yes
		}
		if input.yes != nil && !*input.yes {
			return nil, runnerRefusal("npm runner needs a package install but --yes is disabled")
		}
		if input.yes == nil && os.Getenv("CI") == "" {
			// /dev/null is a character device too (cron, ssh -n), not a terminal.
			null, _ := os.Stat(os.DevNull)
			if stat, err := os.Stdin.Stat(); err == nil && stat.Mode()&os.ModeCharDevice != 0 && (null == nil || !os.SameFile(stat, null)) {
				return nil, runnerRefusal("use --yes to approve an npm runner install in a terminal")
			}
		}
		runner.dir, err = os.MkdirTemp("", "fastvuln-npm-run-")
		if err != nil {
			return nil, err
		}
		if err := npmRunnerSeed(runner.dir, project); err != nil {
			return nil, err
		}
		probe := npmRunnerPreviewArgs(input)
		cmd := resolutionCommand(ctx, npm, probe...)
		cmd.Dir = runner.dir
		if err := registry.check(runQuiet(cmd, registry.env)); err != nil {
			return nil, err
		}
		lock, queries, err := readNpmRunnerLock(runner.dir, registry)
		if err != nil {
			return nil, err
		}
		for _, spec := range input.specs {
			name, _, _ := npmRunnerSpec(spec)
			if _, ok := lock["node_modules/"+name]; !ok {
				return nil, runnerRefusal("npm did not resolve every requested runner package")
			}
		}
		if warm != "" {
			cached, _, err := readNpmRunnerLock(warm, registry)
			if err != nil {
				return nil, err
			}
			for _, spec := range input.specs {
				name, _, _ := npmRunnerSpec(spec)
				key := "node_modules/" + name
				if cached[key].Version != lock[key].Version || cached[key].Resolved != lock[key].Resolved {
					return nil, runnerRefusal("cannot bind the updated npm selection to a warm cache tree")
				}
			}
			tree, err := npmRunnerInstalled(warm, input, cached, true)
			if err != nil {
				return nil, err
			}
			runner.launch = npmRunnerLaunch(tree.bin, warm, input.child)
			return tree.queries, nil
		}
		runner.launch = func(ctx context.Context, env []string) (runnerCommand, error) {
			registry, err := openRunnerRegistry(env, s.config, s.indexes)
			if err != nil {
				return runnerCommand{}, err
			}
			defer registry.close()
			args := npmRunnerResolutionArgs("ci", input.config)
			cmd := resolutionCommand(ctx, npm, args...)
			cmd.Dir = runner.dir
			if err := registry.check(runQuiet(cmd, registry.env)); err != nil {
				return runnerCommand{}, err
			}
			tree, err := npmRunnerInstalled(runner.dir, input, lock, true)
			if err != nil {
				return runnerCommand{}, err
			}
			if !s.ignoreScripts && slices.ContainsFunc(tree.packages, func(p npmRunPackage) bool { return p.HasInstallScript }) {
				args = append([]string{"rebuild"}, input.config...)
				args = append(args, "--offline", "--ignore-scripts=false", "--no-audit", "--no-fund", "--update-notifier=false")
				cmd = resolutionCommand(ctx, npm, args...)
				cmd.Dir = runner.dir
				if err := runQuiet(cmd, env); err != nil {
					return runnerCommand{}, err
				}
				tree, err = npmRunnerInstalled(runner.dir, input, lock, true)
				if err != nil {
					return runnerCommand{}, err
				}
			}
			return npmRunnerLaunch(tree.bin, runner.dir, input.child)(ctx, env)
		}
		return queries, nil
	}
	return plan, nil
}

func npmRunnerResolutionArgs(sub string, config []string) []string {
	args := append([]string{sub}, config...)
	return append(args, "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error", "--update-notifier=false",
		"--allow-git=none", "--allow-remote=none", "--allow-directory=none", "--allow-file=none",
		"--git=fastvuln-git-disabled", "--global=false", "--workspaces=false", "--include-workspace-root=false")
}

func npmRunnerPreviewArgs(input npmRunnerArgs) []string {
	args := npmRunnerResolutionArgs("install", input.config)
	args = append(args, "--package-lock=true", "--package-lock-only", "--save=true", "--dry-run=false", "--")
	return append(args, input.specs...)
}

func npmRunnerLaunch(bin, root string, args []string) func(context.Context, []string) (runnerCommand, error) {
	return func(_ context.Context, env []string) (runnerCommand, error) {
		return runnerCommand{path: bin, args: args, env: runnerPath(env, filepath.Join(root, "node_modules", ".bin"))}, nil
	}
}

func npmRunnerProject(cwd string) string {
	for dir := cwd; ; dir = filepath.Dir(dir) {
		if exists(filepath.Join(dir, "package.json")) || exists(filepath.Join(dir, "node_modules")) {
			return dir
		}
		if filepath.Dir(dir) == dir {
			return ""
		}
	}
}

func npmRunnerSeed(dir, project string) error {
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"fastvuln-runner-preview","version":"0.0.0","private":true}`+"\n"), 0o600); err != nil {
		return err
	}
	if project == "" {
		return nil
	}
	rc, err := os.ReadFile(filepath.Join(project, ".npmrc"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, ".npmrc"), rc, 0o600)
}

func hasNpmBin(root, name string, global bool) bool {
	if !runnerBinName.MatchString(name) {
		return false
	}
	base := filepath.Join(root, "node_modules", ".bin")
	if global {
		base = filepath.Join(root, "bin")
	}
	for _, ext := range []string{"", ".cmd", ".ps1", ".exe"} {
		if _, err := os.Lstat(filepath.Join(base, name+ext)); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

func npmRunnerCache(ctx context.Context, cache string, specs, env []string) (string, error) {
	var hash string
	if len(specs) == 1 {
		h := sha512.Sum512([]byte(specs[0]))
		hash = fmt.Sprintf("%x", h[:8])
	} else {
		node, err := realTool("node")
		if err != nil {
			return "", err
		}
		cmd := resolutionCommand(ctx, node, "-e", `process.stdout.write(require("node:crypto").createHash("sha512").update(process.argv.slice(1).sort((a,b)=>a.localeCompare(b,"en")).join("\n")).digest("hex").slice(0,16))`, "--")
		cmd.Args = append(cmd.Args, specs...)
		cmd.Env = resolutionEnv(env)
		b, err := cmd.Output()
		if err != nil || len(b) != 16 {
			return "", runnerRefusal("cannot identify the matching npm runner cache")
		}
		hash = string(b)
	}
	dir := filepath.Join(cache, "_npx", hash)
	if exists(filepath.Join(dir, "node_modules")) {
		return dir, nil
	}
	return "", nil
}
