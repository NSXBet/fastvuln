package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

func uvRunnerDir(ctx context.Context, uv string, p uvRunnerArgs, env []string, scope string) (string, error) {
	cmd := resolutionCommand(ctx, uv, append(uvRunnerGlobal(p), scope, "dir")...)
	cmd.Env = env
	out, err := cmd.Output()
	dir := strings.TrimSpace(string(out))
	if err != nil || !filepath.IsAbs(dir) || strings.ContainsAny(dir, "\r\n") {
		return "", runnerRefusal("cannot locate uv " + scope + " directory")
	}
	return dir, nil
}

func uvExistingRunner(ctx context.Context, uv string, p uvRunnerArgs, interpreter string, env []string) (uvRunTree, error) {
	var noMatch uvRunTree
	if len(p.specs) != 1 {
		return noMatch, nil
	}
	name, specifier := uvRunnerRequirement(p.specs[0])
	if name == "" {
		return noMatch, nil
	}
	toolDir, err := uvRunnerDir(ctx, uv, p, env, "tool")
	if err != nil {
		return noMatch, err
	}
	installed := filepath.Join(toolDir, name)
	if exists(installed) {
		var receipt struct {
			Tool struct {
				Requirements []struct{ Name string }
				Entrypoints  []struct{ Name, From string }
			}
		}
		_, err := toml.DecodeFile(filepath.Join(installed, "uv-receipt.toml"), &receipt)
		if err != nil || len(receipt.Tool.Requirements) != 1 || receipt.Tool.Requirements[0].Name != name ||
			!slices.ContainsFunc(receipt.Tool.Entrypoints, func(ep struct{ Name, From string }) bool {
				return ep.Name == p.bin && ep.From == name
			}) {
			return noMatch, runnerRefusal("cannot verify the installed uv tool receipt")
		}
		tree, match, err := uvWarmCandidate(installed, p, name, specifier, interpreter, p.python != "")
		if err != nil || match {
			return tree, err
		}
	}
	if slices.Contains(p.globals, "--no-cache") || slices.Contains(p.globals, "-n") {
		return noMatch, nil
	}
	cache, err := uvRunnerDir(ctx, uv, p, env, "cache")
	if err != nil {
		return noMatch, err
	}
	dirs, err := filepath.Glob(filepath.Join(cache, "environments-v2", "*", "*", "pyvenv.cfg"))
	if err != nil {
		return noMatch, err
	}
	var chosen uvRunTree
	for _, config := range dirs {
		root := filepath.Dir(config)
		warm, match, err := uvWarmCandidate(root, p, name, specifier, interpreter, true)
		if err != nil {
			return noMatch, err
		}
		if !match {
			continue
		}
		if chosen.bin != "" {
			return noMatch, runnerRefusal("cannot identify which matching cached uv tool environment will run")
		}
		chosen = warm
	}
	return chosen, nil
}

func uvWarmCandidate(root string, p uvRunnerArgs, name, specifier, interpreter string, strictPython bool) (uvRunTree, bool, error) {
	var noMatch uvRunTree
	path, err := filepath.EvalSymlinks(filepath.Join(root, "bin", "python"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return noMatch, false, nil
		}
		return noMatch, false, err
	}
	if strictPython && path != interpreter {
		return noMatch, false, nil
	}
	if !exists(filepath.Join(root, "bin", p.bin)) {
		return noMatch, false, nil
	}
	dists, err := filepath.Glob(filepath.Join(root, "lib", "python*", "site-packages", strings.ReplaceAll(name, "-", "_")+"-*.dist-info"))
	if err != nil || len(dists) == 0 {
		return noMatch, false, err
	}
	if len(dists) != 1 {
		return noMatch, false, runnerRefusal("cannot identify a unique installed uv tool package")
	}
	_, version, err := uvMetadata(dists[0])
	if err != nil {
		return noMatch, false, err
	}
	match, err := uvWarmSatisfies(version, specifier)
	if err != nil || !match {
		return noMatch, false, err
	}
	contents, err := os.ReadFile(filepath.Join(root, "pyvenv.cfg"))
	if err != nil || !strings.Contains(string(contents), "include-system-site-packages = false") {
		return noMatch, false, runnerRefusal("cannot verify isolation of the selected warm uv environment")
	}
	tree, err := uvRunnerTree(root, p, nil)
	return tree, err == nil, err
}

func uvRunnerRequirement(spec string) (name, version string) {
	i := strings.IndexAny(spec, " !<>=~([;")
	if i == -1 {
		i = len(spec)
	}
	return strings.TrimSuffix(pythonPackageKey(spec[:i], ""), "=="), strings.TrimSpace(spec[i:])
}

func uvWarmSatisfies(version, specifier string) (bool, error) {
	if specifier == "" {
		return true, nil
	}
	for clause := range strings.SplitSeq(specifier, ",") {
		clause = strings.TrimSpace(clause)
		i := strings.IndexFunc(clause, func(c rune) bool { return !strings.ContainsRune("!<>=~", c) })
		if i <= 0 {
			return false, runnerRefusal("cannot verify the cached uv tool version constraint")
		}
		op, want := clause[:i], strings.TrimSpace(clause[i:])
		cmp := 0
		if want != version {
			v, want := uvNumericVersion(version), uvNumericVersion(want)
			if v == nil || want == nil {
				return false, runnerRefusal("cannot verify the cached uv tool version constraint")
			}
			cmp = slices.Compare(v, want)
		}
		switch op {
		case "==":
			if cmp != 0 {
				return false, nil
			}
		case "!=":
			if cmp == 0 {
				return false, nil
			}
		case ">=":
			if cmp < 0 {
				return false, nil
			}
		case ">":
			if cmp <= 0 {
				return false, nil
			}
		case "<=":
			if cmp > 0 {
				return false, nil
			}
		case "<":
			if cmp >= 0 {
				return false, nil
			}
		default:
			return false, runnerRefusal("cannot verify the cached uv tool version constraint")
		}
	}
	return true, nil
}

func uvNumericVersion(version string) []int {
	parts := make([]int, 0, strings.Count(version, ".")+1)
	for v := range strings.SplitSeq(version, ".") {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil
		}
		parts = append(parts, n)
	}
	for len(parts) > 1 && parts[len(parts)-1] == 0 {
		parts = parts[:len(parts)-1]
	}
	return parts
}
