package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/BurntSushi/toml"
	"github.com/NSXBet/fastvuln/apps/cli/internal/installproxy"
	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

func uvRunnerBaseArgs(p uvRunnerArgs, sub, interpreter string) []string {
	args := append(uvRunnerGlobal(p), sub, "--no-build", "--no-python-downloads", "--python", interpreter)
	if sub == "sync" {
		args = append(args, "--frozen")
	}
	return append(args, p.resolver...)
}

func uvRunnerBaseQueries(ctx context.Context, uv string, p uvRunnerArgs, project, interpreter string, env []string, registry *runnerRegistry) ([]fastvuln.Query, error) {
	var selected []fastvuln.Query
	lock := filepath.Join(project, "uv.lock")
	if p.noSync {
		venv := filepath.Join(project, ".venv")
		var err error
		selected, err = uvRunnerBaseInstalled(venv, interpreter)
		if err != nil {
			return nil, err
		}
	} else {
		check := append(uvRunnerBaseArgs(p, "lock", interpreter), "--check")
		cmd := resolutionCommand(ctx, uv, check...)
		cmd.Dir = project
		if err := registry.check(runQuiet(cmd, env)); err != nil {
			return nil, runnerRefusal("uv run could not verify that uv.lock matches the project")
		}
		args := uvRunnerBaseArgs(p, "sync", interpreter)
		pre := len(uvRunnerGlobal(p)) + 1
		// The dry-run preview must use the same root as the final sync.
		args = slices.Insert(args, 0, "--directory", project)
		pre += 2
		python := &pythonInstall{args: args}
		var err error
		selected, err = uvSyncQueries(ctx, uv, env, args, pre, python, lock)
		if err := registry.check(err); err != nil {
			return nil, err
		}
	}
	var uvLock struct {
		Package []struct {
			Name, Version string
			Source        map[string]string
			Wheels        []struct{ URL, Hash string }
		}
	}
	if _, err := toml.DecodeFile(lock, &uvLock); err != nil {
		return nil, err
	}
	registryEntries := make(map[string]bool)
	for _, pkg := range uvLock.Package {
		if !registry.allows(pkg.Source["registry"]) || len(pkg.Wheels) == 0 {
			continue
		}
		ok := true
		for _, wheel := range pkg.Wheels {
			ok = ok && registry.allows(wheel.URL) && wheel.Hash != ""
		}
		if ok {
			registryEntries[pythonPackageKey(pkg.Name, pkg.Version)] = true
		}
	}
	for _, pkg := range selected {
		if !registryEntries[pythonPackageKey(pkg.Name, pkg.Version)] {
			return nil, runnerRefusal("the uv project environment contains a package not bound to a registry wheel in uv.lock")
		}
	}
	return selected, nil
}

func uvRunnerBaseInstalled(root, interpreter string) ([]fastvuln.Query, error) {
	python, err := filepath.EvalSymlinks(filepath.Join(root, "bin", "python"))
	if err != nil || python != interpreter {
		return nil, runnerRefusal("the uv project environment does not match the selected interpreter")
	}
	site, err := uvRunnerSite(root)
	if err != nil {
		return nil, err
	}
	distributions, err := filepath.Glob(filepath.Join(site, "*.dist-info"))
	if err != nil {
		return nil, err
	}
	selected := make([]fastvuln.Query, 0, len(distributions))
	for _, dist := range distributions {
		if _, err := runnerLocalPath(root, dist); err != nil {
			return nil, err
		}
		name, version, err := uvMetadata(dist)
		if err != nil {
			return nil, err
		}
		selected = append(selected, fastvuln.Query{Ecosystem: "PyPI", Name: name, Version: version})
	}
	return selected, nil
}

func uvRunnerSite(venv string) (string, error) {
	paths, err := filepath.Glob(filepath.Join(venv, "lib", "python*", "site-packages"))
	if err != nil || len(paths) != 1 {
		return "", runnerRefusal("cannot identify the site-packages of the selected uv environment")
	}
	return runnerLocalPath(venv, paths[0])
}

func uvRunnerBaseSatisfies(base []fastvuln.Query, specs []string) bool {
	for _, req := range specs {
		name, spec := uvRunnerRequirement(req)
		if !slices.ContainsFunc(base, func(q fastvuln.Query) bool {
			matched, _ := uvWarmSatisfies(q.Version, spec)
			return pythonPackageKey(q.Name, "") == pythonPackageKey(name, "") && matched
		}) {
			return false
		}
	}
	return true
}

func uvRunnerSyncBase(ctx context.Context, uv string, p uvRunnerArgs, project, interpreter string, env, indexes []string, expected []fastvuln.Query) (string, error) {
	if !p.noSync {
		registry, err := openRunnerRegistry(env, installproxy.ToolConfig{}, indexes)
		if err != nil {
			return "", err
		}
		defer registry.close()
		env = runnerEnv(slices.Clone(registry.env), "UV_PYTHON_DOWNLOADS", "never")
		cmd := resolutionCommand(ctx, uv, uvRunnerBaseArgs(p, "sync", interpreter)...)
		cmd.Dir = project
		if err := registry.check(runQuiet(cmd, env)); err != nil {
			return "", err
		}
	}
	root := filepath.Join(project, ".venv")
	found, err := uvRunnerBaseInstalled(root, interpreter)
	if err != nil {
		return "", err
	}
	compare := func(a, b fastvuln.Query) int {
		ak, bk := pythonPackageKey(a.Name, a.Version), pythonPackageKey(b.Name, b.Version)
		if ak < bk {
			return -1
		}
		if ak > bk {
			return 1
		}
		return 0
	}
	slices.SortFunc(found, compare)
	expected = slices.Clone(expected)
	slices.SortFunc(expected, compare)
	if !slices.EqualFunc(found, expected, func(a, b fastvuln.Query) bool { return compare(a, b) == 0 }) {
		return "", runnerRefusal("the uv project environment differs from its checked plan")
	}
	return root, nil
}

// Layer the checked project site behind the overlay. Python will read this
// file only after the install verdict, when the checked command starts.
func uvRunnerLayerBase(overlay, base string) error {
	site, err := uvRunnerSite(overlay)
	if err != nil {
		return err
	}
	baseSite, err := uvRunnerSite(base)
	if err != nil {
		return err
	}
	quoted, err := json.Marshal(baseSite)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(site, "fastvuln-project.pth"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintf(f, "import site; site.addsitedir(%s)\n", quoted)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}
