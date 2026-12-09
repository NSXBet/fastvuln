package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"golang.org/x/mod/semver"
)

// This is the oldest release supported for the JSON preview plan, pinned in CI.
const uvMinimumPreviewVersion = "0.13.12"

func uvNoBuildEnv(env []string) []string {
	return append(slices.DeleteFunc(env, func(entry string) bool {
		key, _, _ := strings.Cut(entry, "=")
		return strings.EqualFold(key, "UV_NO_BUILD")
	}), "UV_NO_BUILD=1")
}

var uvGlobalValues = strings.Fields("--color --allow-insecure-host --directory --project --config-file --cache-dir --preview-features")
var uvGlobalSwitches = strings.Fields("-q --quiet -v --verbose -qq -qqq -vv -vvv --system-certs --native-tls --offline --no-progress " +
	"--no-config -n --no-cache --preview --no-preview -h --help -V --version")

// An unrecognized global option may consume the next token. Never mistake
// that value for a command and let a checked install pass through.
func uvSubcommand(args []string) (string, []string, error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return "", nil, nil // uv does not accept a subcommand after --.
		}
		if !strings.HasPrefix(arg, "-") {
			return arg, args[i+1:], nil
		}
		key, _, inline := strings.Cut(arg, "=")
		switch {
		case slices.Contains(uvGlobalValues, key):
			if !inline {
				i++
				if i == len(args) {
					return "", nil, pythonWrapperRefusal(fmt.Sprintf("uv global option %s needs a value", key))
				}
			}
		case slices.Contains(uvGlobalSwitches, arg):
		default:
			return "", nil, pythonWrapperRefusal(fmt.Sprintf("unsupported uv global option %s; use full option names and separate short flags", key))
		}
	}
	return "", nil, nil
}

func checkUvPreviewVersion(ctx context.Context, bin string, env []string) error {
	cmd := resolutionCommand(ctx, bin, "--version")
	cmd.Env = resolutionEnv(env)
	out, err := cmd.Output()
	fields := strings.Fields(string(out))
	if err == nil && len(fields) > 1 && fields[0] == "uv" {
		v := "v" + fields[1]
		if semver.Compare(v, "v"+uvMinimumPreviewVersion) >= 0 {
			return nil
		}
	}
	return pythonWrapperRefusal(fmt.Sprintf("uv's JSON preview plan requires uv %s or newer; upgrade uv", uvMinimumPreviewVersion))
}

type uvChange struct{ Name, Version, Action string }

var uvChangeLine = regexp.MustCompile(`(?m)^ [+~] ([a-zA-Z0-9._-]+)(?:==(\S+))?(?: (@|\(from) .*)?\r?$`)
var pythonNameSeparator = regexp.MustCompile(`[-_.]+`)

func pythonPackageKey(name, version string) string {
	return strings.ToLower(pythonNameSeparator.ReplaceAllString(name, "-")) + "==" + version
}

func uvPlanQueries(stdout, stderr []byte, project, allowSource bool) ([]fastvuln.Query, error) {
	var plan struct {
		Schema  struct{ Version string }
		DryRun  bool `json:"dry_run"`
		Changes *[]uvChange
		Sync    struct{ Changes *[]uvChange }
	}
	if err := json.Unmarshal(stdout, &plan); err != nil {
		return nil, pythonWrapperRefusal(fmt.Sprintf("cannot read uv install plan: %v; use a uv build with the JSON preview format", err))
	}
	changes := plan.Changes
	if project {
		changes = plan.Sync.Changes
	}
	if plan.Schema.Version != "preview" || !plan.DryRun || changes == nil {
		return nil, pythonWrapperRefusal("unrecognized uv dry-run plan; use a uv build with the JSON preview format")
	}
	var direct, registry map[string]bool
	if !project {
		// The pinned JSON format omits origin. Require the corresponding text
		// line as well, so quiet or changed output cannot hide a direct source.
		direct, registry = map[string]bool{}, map[string]bool{}
		for _, line := range uvChangeLine.FindAllStringSubmatch(string(stderr), -1) {
			if line[3] != "" {
				direct[pythonPackageKey(line[1], "")] = true
			} else if line[2] != "" {
				registry[pythonPackageKey(line[1], line[2])] = true
			}
		}
	}
	queries := make([]fastvuln.Query, 0, len(*changes))
	for _, change := range *changes {
		switch change.Action {
		case "uninstalled":
			continue
		case "installed", "reinstalled":
		default:
			return nil, fmt.Errorf("unrecognized action in uv dry-run plan")
		}
		if change.Name == "" || change.Version == "" {
			return nil, fmt.Errorf("incomplete package in uv dry-run plan")
		}
		if direct[pythonPackageKey(change.Name, "")] {
			if !allowSource {
				return nil, sourceRefusal("uv reported a direct reference")
			}
			continue
		}
		if !project && !allowSource && !registry[pythonPackageKey(change.Name, change.Version)] {
			return nil, sourceRefusal("cannot verify package origin in uv dry-run plan")
		}
		queries = append(queries, fastvuln.Query{Ecosystem: "PyPI", Name: change.Name, Version: change.Version})
	}
	return queries, nil
}

func uvProbe(ctx context.Context, bin string, env, args []string, pre int, python *pythonInstall, project bool) ([]fastvuln.Query, error) {
	global := uvProbeOutput(args[:pre])
	probe := uvProbeOutput(withoutOption(args[pre:], "--output-format"))
	probe = slices.DeleteFunc(probe, func(arg string) bool { return arg == "--dry-run" || arg == "--check" })
	if project && !slices.Contains(probe, "--reinstall") {
		// Ask uv to include already-installed dependencies in the selected plan.
		// Only the dry run receives --reinstall, not the real sync.
		probe = append([]string{"--reinstall"}, probe...)
	}
	probe = append([]string{"--dry-run", "--output-format", "json", "--color", "never"}, probe...)
	cmd := resolutionCommand(ctx, bin, append(global, probe...)...)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr, cmd.Env = &out, &stderr, resolutionEnv(env)
	if err := cmd.Run(); err != nil {
		return nil, python.resolveError(fmt.Errorf("uv dry run: %w\n%s", err, stderr.String()))
	}
	return uvPlanQueries(out.Bytes(), stderr.Bytes(), project, python.allowSource)
}

func uvProbeOutput(args []string) []string {
	return slices.DeleteFunc(withoutOption(args, "--color"), func(arg string) bool {
		return arg == "--quiet" || arg == "-q" || arg == "-qq" || arg == "-qqq"
	})
}

func uvWorkspaceDir(bin, project string, opts ...string) (string, error) {
	cmd := exec.Command(bin, append([]string{"workspace", "dir", "--offline"}, opts...)...)
	cmd.Dir = project
	cmd.Env = slices.DeleteFunc(cmd.Environ(), func(value string) bool {
		return strings.HasPrefix(value, "UV_WORKING_DIR=") || strings.HasPrefix(value, "UV_PROJECT=")
	})
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("cannot find uv workspace lock directory: %w", err)
	}
	dir := strings.TrimSpace(string(out))
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("cannot read uv workspace lock directory")
	}
	return dir, nil
}

var uvLockValues = strings.Fields(
	"--directory --project --config-file --color --cache-dir --allow-insecure-host --python -p " +
		"--index --default-index --index-url -i --extra-index-url --find-links -f --index-strategy --keyring-provider " +
		"--resolution --prerelease --prerelease-package --fork-strategy --exclude-newer --exclude-newer-package --no-sources-package " +
		"--config-setting -C --config-settings-package --no-build-isolation-package --no-build-package --no-binary-package --link-mode --refresh-package")
var uvLockSwitches = strings.Fields(
	"--no-config --quiet -q --verbose -v --system-certs --native-tls --offline --no-progress --no-cache -n --refresh " +
		"--managed-python --no-managed-python --no-python-downloads --no-index --no-sources --no-build-isolation --no-build --no-binary --require-build-hashes --no-require-build-hashes")
var uvSyncOnlyValues = strings.Fields(
	"--extra --output-format --no-extra --group --no-group --only-group --no-editable-package --no-install-package --package --python-platform --reinstall-package")
var uvSyncOnlySwitches = strings.Fields(
	"--all-extras --no-dev --only-dev --no-default-groups --all-groups --no-editable --inexact --active --no-install-project " +
		"--no-install-workspace --no-install-local --locked --frozen --dry-run --all-packages --check --reinstall --compile-bytecode")

func uvLockArgs(sub string, args []string) ([]string, error) {
	values, switches := uvSyncOnlyValues, uvSyncOnlySwitches
	if sub == "run" {
		values, switches = uvRunValues, uvRunSwitches
	}
	var lock []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		key, _, inline := pythonOption(arg)
		start := i
		switch {
		case slices.Contains(uvLockValues, key), slices.Contains(values, key):
			if !inline {
				i++
				if i == len(args) {
					return nil, pythonWrapperRefusal(fmt.Sprintf("uv %s option %s needs a value", sub, key))
				}
			}
			if slices.Contains(uvLockValues, key) {
				lock = append(lock, args[start:i+1]...)
			}
		case slices.Contains(uvLockSwitches, arg), arg == "-vv" || arg == "-vvv" || arg == "-qq" || arg == "-qqq":
			lock = append(lock, arg)
		case slices.Contains(switches, arg):
		case key == "-U" || key == "--upgrade" || key == "-P" || key == "--upgrade-package" || key == "--upgrade-group":
			return nil, uvUpgradeRefusal(sub, key)
		case key == "--script":
			return nil, pythonWrapperRefusal("uv sync for scripts is not checked")
		default:
			return nil, pythonWrapperRefusal(fmt.Sprintf("unsupported uv %s option %s; use full option names and separate short flags", sub, key))
		}
	}
	return lock, nil
}

func planUvSync(bin string, args, rest []string, dir, lock string) (*installPlan, error) {
	projectOpts, err := uvLockArgs("sync", rest)
	if err != nil {
		return nil, err
	}
	python, err := planPython("uv", args, rest, dir, pythonProject)
	if err != nil {
		return nil, err
	}
	pre := len(args) - len(rest)
	prefix := slices.Clone(args[:pre-1])
	newLock := !slices.Contains(rest, "--locked") && !slices.Contains(rest, "--frozen") &&
		!on(os.Getenv("UV_LOCKED")) && !on(os.Getenv("UV_FROZEN"))
	if newLock && (slices.Contains(rest, "--dry-run") || slices.Contains(rest, "--check")) {
		return nil, pythonWrapperRefusal("uv sync dry runs and checks must be pinned to a lock; run fastvuln uv sync --locked with --dry-run or --check")
	}
	if !newLock && !exists(lock) {
		return nil, pythonWrapperRefusal("uv sync is pinned to an existing lock but uv.lock is missing; run uv lock first")
	}
	plan := &installPlan{ecosystem: "PyPI", python: python}
	if newLock {
		plan.backup = []string{lock}
		// Pin both invocations to the lock we make, including when policy
		// selects a different set of extras or groups from the universal lock.
		python.args = slices.Insert(python.args, pre, "--frozen")
		if !python.allowSource && !slices.Contains(projectOpts, "--no-build") {
			projectOpts = append(projectOpts, "--no-build")
		}
	}
	plan.resolve = func(ctx context.Context, env []string) ([]fastvuln.Query, error) {
		if err := checkUvPreviewVersion(ctx, bin, env); err != nil {
			return nil, err
		}
		if newLock {
			lockArgs := append(append(prefix, "lock"), projectOpts...)
			if err := runQuiet(resolutionCommand(ctx, bin, lockArgs...), env); err != nil {
				return nil, python.resolveError(err)
			}
		}
		return uvSyncQueries(ctx, bin, env, python.args, pre, python, lock)
	}
	return plan, nil
}

func uvSyncQueries(ctx context.Context, bin string, env, args []string, pre int, python *pythonInstall, lock string) ([]fastvuln.Query, error) {
	qs, err := uvProbe(ctx, bin, env, args, pre, python, true)
	if err != nil {
		return nil, err
	}
	if !python.allowSource {
		selected := make(map[string]bool, len(qs))
		for _, q := range qs {
			selected[pythonPackageKey(q.Name, q.Version)] = true
		}
		if err := checkUvLockSources(lock, selected); err != nil {
			return nil, err
		}
	}
	return qs, nil
}

var uvRunValues = slices.Concat(uvLockValues, uvSyncOnlyValues, []string{"--env-file"})
var uvRunOnlySwitches = strings.Fields("--module -m --script -s --gui-script --exact --no-env-file --isolated --no-sync")
var uvRunSwitches = slices.Concat(uvLockSwitches, uvSyncOnlySwitches, uvRunOnlySwitches)

func uvUpgradeRefusal(sub, flag string) error {
	lockFlag := "--upgrade"
	switch flag {
	case "-P", "--upgrade-package":
		lockFlag = "--upgrade-package PACKAGE"
	case "--upgrade-group":
		lockFlag = "--upgrade-group GROUP"
	}
	retry := "then retry without the upgrade flag"
	if sub == "sync" {
		retry = "then run fastvuln uv sync --locked"
	}
	return pythonWrapperRefusal(fmt.Sprintf("uv %s upgrade is not checked; run uv lock %s, %s", sub, lockFlag, retry))
}

func uvRunScriptRefusal() error {
	return pythonWrapperRefusal("uv run scripts with inline metadata, remote or stdin scripts, and runs without a project are not checked")
}

// uvRunArgs separates uv's options from the command it executes.
func uvRunArgs(args []string) (opts, command []string, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return args[:i], args[i:], nil
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			return args[:i], args[i:], nil
		}
		key, _, inline := pythonOption(arg)
		switch key {
		case "--with", "-w", "--with-editable", "--with-requirements":
			return nil, nil, pythonWrapperRefusal("uv run extra requirements are not checked; use fastvuln uv add PACKAGE and retry without the --with option")
		case "--no-project":
			return nil, nil, uvRunScriptRefusal()
		case "--upgrade", "-U", "--upgrade-package", "-P", "--upgrade-group":
			return nil, nil, uvUpgradeRefusal("run", key)
		}
		switch {
		case slices.Contains(uvRunValues, key):
			if !inline {
				i++
				if i == len(args) {
					return nil, nil, pythonWrapperRefusal(fmt.Sprintf("uv run option %s needs a value", key))
				}
			}
		case slices.Contains(uvRunSwitches, arg), arg == "-vv" || arg == "-vvv" || arg == "-qq" || arg == "-qqq":
		default:
			return nil, nil, pythonWrapperRefusal(fmt.Sprintf("unsupported uv run option %s; use full option names and separate short flags", key))
		}
	}
	return args, nil, nil
}

func checkUvRunScript(dir string, opts, command []string) error {
	if len(command) > 0 && command[0] == "--" {
		command = command[1:]
	}
	if len(command) == 0 {
		return nil
	}
	first := command[0]
	ext := strings.ToLower(filepath.Ext(first))
	if first == "-" || strings.Contains(first, "://") {
		return uvRunScriptRefusal()
	}
	forced := slices.Contains(opts, "--script") || slices.Contains(opts, "-s") || slices.Contains(opts, "--gui-script")
	if !forced && ext != ".py" && ext != ".pyw" {
		return nil
	}
	if !filepath.IsAbs(first) {
		first = filepath.Join(dir, first)
	}
	stat, err := os.Stat(first)
	if err != nil || !stat.Mode().IsRegular() {
		return pythonWrapperRefusal("uv run cannot inspect the local script for inline metadata")
	}
	data, err := os.ReadFile(first)
	if err != nil {
		return pythonWrapperRefusal("uv run cannot read the local script to check for inline metadata")
	}
	for line := range strings.SplitSeq(strings.TrimPrefix(string(data), "\uFEFF"), "\n") {
		if strings.TrimSpace(line) == "# /// script" {
			return uvRunScriptRefusal()
		}
	}
	return nil
}

func planUvRun(bin string, args, opts, command []string, dir, lock string) (*installPlan, error) {
	if lock == "" || !exists(lock) {
		return nil, pythonWrapperRefusal("uv run requires a project lockfile; run fastvuln uv sync or uv lock first")
	}
	prefix := args[:len(args)-len(command)]
	python, err := planPython("uv", prefix, opts, dir, pythonProject)
	if err != nil {
		return nil, err
	}
	python.args = slices.Clone(python.args)
	if !slices.Contains(opts, "--frozen") && !slices.Contains(opts, "--locked") {
		python.args = append(python.args, "--locked")
	}
	python.args = append(python.args, command...)
	lockOpts, err := uvLockArgs("run", opts)
	if err != nil {
		return nil, err
	}
	if !python.allowSource && !slices.Contains(lockOpts, "--no-build") {
		lockOpts = append(lockOpts, "--no-build")
	}
	global := prefix[:len(prefix)-len(opts)-1]
	check := append(slices.Clone(global), "lock", "--check")
	check = append(check, lockOpts...)
	isolatedEnv := strings.ToLower(os.Getenv("UV_ISOLATED"))
	isolated := slices.Contains(opts, "--isolated") || (isolatedEnv != "" && !off(isolatedEnv))
	syncArgs := append(slices.Clone(global), "sync", "--frozen")
	for i := 0; i < len(opts); i++ {
		arg := opts[i]
		key, _, inline := pythonOption(arg)
		switch {
		case key == "--env-file":
			if !inline {
				i++
			}
		case slices.Contains(uvRunOnlySwitches, arg), arg == "--locked", arg == "--frozen":
		default:
			syncArgs = append(syncArgs, arg)
			if !inline && slices.Contains(uvRunValues, key) {
				i++
				syncArgs = append(syncArgs, opts[i])
			}
		}
	}
	if !python.allowSource && !slices.Contains(syncArgs, "--no-build") {
		syncArgs = append(syncArgs, "--no-build")
	}
	return &installPlan{ecosystem: "PyPI", python: python, resolve: func(ctx context.Context, env []string) ([]fastvuln.Query, error) {
		if !isolated {
			if err := checkUvPreviewVersion(ctx, bin, env); err != nil {
				return nil, err
			}
		}
		// Ask uv to validate the manifest, including workspace members and
		// settings. mtimes alone cannot tell if the lock is current.
		cmd := resolutionCommand(ctx, bin, check...)
		cmd.Env = resolutionEnv(env)
		if err := cmd.Run(); err != nil {
			return nil, pythonWrapperRefusal("uv run could not verify that uv.lock matches the project; run fastvuln uv sync or uv lock first")
		}
		if !isolated {
			return uvSyncQueries(ctx, bin, env, syncArgs, len(global)+1, python, lock)
		}
		// A project sync cannot preview run's temporary isolated environment.
		if !python.allowSource {
			if err := checkUvLockSources(lock, nil); err != nil {
				return nil, err
			}
		}
		return lockQueries(ctx, lock)
	}}, nil
}

func uvRunNoSync(opts []string) bool {
	for i := 0; i < len(opts); i++ {
		key, _, inline := pythonOption(opts[i])
		if key == "--no-sync" {
			return true
		}
		if !inline && slices.Contains(uvRunValues, key) {
			i++
		}
	}
	return false
}
