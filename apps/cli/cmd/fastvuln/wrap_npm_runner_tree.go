package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

type npmRunPackage struct {
	Name, Version, Resolved, Integrity                   string
	Link, InBundle, HasInstallScript, Optional           bool
	Bin                                                  json.RawMessage
	Dependencies, OptionalDependencies, PeerDependencies map[string]string
}

type npmRunTree struct {
	bin      string
	packages []npmRunPackage
	queries  []fastvuln.Query
}

var npmExactVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?(?:\+[a-zA-Z0-9.-]+)?$`)

func readNpmRunnerLock(root string, registry *runnerRegistry) (map[string]npmRunPackage, []fastvuln.Query, error) {
	path := filepath.Join(root, "npm-shrinkwrap.json")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		path = filepath.Join(root, "package-lock.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, runnerRefusal("cannot read the selected npm runner lock")
	}
	var lock struct {
		Version  int `json:"lockfileVersion"`
		Packages map[string]npmRunPackage
	}
	if err := json.Unmarshal(data, &lock); err != nil || lock.Version < 2 || len(lock.Packages) < 2 {
		return nil, nil, runnerRefusal("invalid or empty npm runner lock")
	}
	delete(lock.Packages, "")
	queries := make([]fastvuln.Query, 0, len(lock.Packages))
	for key, p := range lock.Packages {
		name := npmTreeName(key)
		if name == "" || p.Link || p.InBundle || p.Version == "" || p.Name != "" && p.Name != name ||
			!strings.HasPrefix(p.Integrity, "sha512-") || !registry.allows(p.Resolved) {
			return nil, nil, runnerRefusal("the npm runner lock contains a non-registry or unverifiable package")
		}
		for _, deps := range []map[string]string{p.Dependencies, p.OptionalDependencies, p.PeerDependencies} {
			for name, version := range deps {
				if _, _, err := npmRunnerSpec(name + "@" + version); err != nil {
					return nil, nil, err
				}
			}
		}
		queries = append(queries, fastvuln.Query{Ecosystem: "npm", Name: name, Version: p.Version})
	}
	return lock.Packages, queries, nil
}

func npmTreeName(key string) string {
	if !strings.HasPrefix(key, "node_modules/") || !filepath.IsLocal(filepath.FromSlash(key)) ||
		strings.ContainsAny(key, "\\:") || strings.Contains(key, "/../") || strings.Contains(key, "/./") {
		return ""
	}
	last := key[len("node_modules/"):]
	if i := strings.LastIndex(last, "/node_modules/"); i >= 0 {
		last = last[i+len("/node_modules/"):]
	}
	if !npmRunnerName.MatchString(last) {
		return ""
	}
	return last
}

func npmReadManifest(root string) (npmRunPackage, error) {
	b, err := os.ReadFile(filepath.Join(root, "package.json"))
	var p npmRunPackage
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(b, &p)
}

func npmExistingRunner(ctx context.Context, root string, input npmRunnerArgs, registry *runnerRegistry, warm bool) (npmRunTree, bool, error) {
	found := 0
	explicitBin := input.bin
	if input.implicit && len(input.specs) == 1 && runnerBinName.MatchString(input.specs[0]) &&
		hasNpmBin(root, input.specs[0], false) {
		explicitBin = input.specs[0]
	}
	if !warm && input.implicit && runnerBinName.MatchString(input.specs[0]) {
		p, err := npmReadManifest(root)
		if err == nil {
			bins, err := npmManifestBins(p)
			if err != nil {
				return npmRunTree{}, false, err
			}
			if bins[input.specs[0]] != "" {
				return npmRunTree{}, false, runnerRefusal("cannot verify an npm self-project executable")
			}
		}
	}
	for _, spec := range input.specs {
		name, version, _ := npmRunnerSpec(spec)
		p, err := npmReadManifest(filepath.Join(root, "node_modules", name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return npmRunTree{}, false, runnerRefusal("cannot read an installed npm runner candidate")
		}
		if warm && !npmExactVersion.MatchString(version) {
			return npmRunTree{}, false, nil // The fresh manifest decides whether to use this cache.
		}
		match, err := npmInstalledSatisfies(ctx, version, p.Version, registry.env)
		if err != nil {
			return npmRunTree{}, false, err
		}
		if match {
			found++
		}
	}
	if found == 0 && !(input.implicit && explicitBin != "") {
		if explicitBin != "" && hasNpmBin(root, explicitBin, false) {
			return npmRunTree{}, false, runnerRefusal("an npm runner binary outside the requested packages shadows the executable")
		}
		return npmRunTree{}, false, nil
	}
	if found != len(input.specs) && !(input.implicit && explicitBin != "") {
		return npmRunTree{}, false, runnerRefusal("cannot verify a mixed installed and unresolved npm runner selection")
	}
	lock, _, err := readNpmRunnerLock(root, registry)
	if err != nil {
		return npmRunTree{}, false, err
	}
	input.bin = explicitBin
	tree, err := npmRunnerInstalled(root, input, lock, warm)
	return tree, err == nil, err
}

func npmInstalledSatisfies(ctx context.Context, version, installed string, env []string) (bool, error) {
	switch {
	case version == "", version == "*", version == installed:
		return true, nil
	case npmExactVersion.MatchString(version):
		return false, nil
	}
	node, err := realTool("node")
	if err != nil {
		return false, err
	}
	// Use the npm paired with Node, not a dependency loaded from the project.
	const script = `
const path = require("node:path");
let semver;
for (const base of [path.join(path.dirname(process.execPath),"../lib/node_modules/npm"), "/usr/share/nodejs/npm", path.join(path.dirname(process.execPath),"node_modules/npm")]) {
  try { semver = require(path.join(base,"node_modules/semver")); break; } catch {}
}
if (!semver) process.exit(2);
const [installed, range] = process.argv.slice(1);
process.stdout.write(semver.validRange(range) === null ? "tag" : String(semver.satisfies(installed, range)));
`
	cmd := resolutionCommand(ctx, node, "-e", script, "--", installed, version)
	cmd.Env = resolutionEnv(env)
	data, err := cmd.Output()
	if err != nil || string(data) == "tag" {
		return false, runnerRefusal("cannot verify whether the installed npm version matches the requested spec")
	}
	return string(data) == "true", nil
}

func npmRunnerInstalled(root string, input npmRunnerArgs, lock map[string]npmRunPackage, requireRequested bool) (npmRunTree, error) {
	result := npmRunTree{}
	selected := make(map[string]bool, len(input.specs))
	for _, spec := range input.specs {
		name, _, _ := npmRunnerSpec(spec)
		selected[name] = true
	}
	if !input.implicit && input.bin != "" || requireRequested {
		lock = npmRunnerClosure(lock, selected)
	}
	binDir := filepath.Join(root, "node_modules", ".bin")
	bin := input.bin
	for key, record := range lock {
		name := npmTreeName(key)
		dir := filepath.Join(root, filepath.FromSlash(key))
		p, err := npmReadManifest(dir)
		if errors.Is(err, os.ErrNotExist) && (record.Optional || !requireRequested && !selected[name]) {
			continue
		}
		if err != nil || p.Name != name || p.Version != record.Version {
			return result, runnerRefusal("the installed npm runner tree differs from its lock")
		}
		if _, err := runnerLocalPath(root, dir); err != nil {
			return result, err
		}
		result.packages = append(result.packages, record)
		result.queries = append(result.queries, fastvuln.Query{Ecosystem: "npm", Name: name, Version: p.Version})
		bins, err := npmManifestBins(p)
		if err != nil {
			return result, err
		}
		if !strings.Contains(strings.TrimPrefix(key, "node_modules/"), "/node_modules/") && selected[name] && input.bin == "" {
			chosen := npmDefaultBin(name, bins)
			if chosen == "" {
				return result, runnerRefusal("npm package has no unique executable")
			}
			bin = chosen
		}
	}
	if !runnerBinName.MatchString(bin) {
		return result, runnerRefusal("cannot identify the npm package executable")
	}
	link := filepath.Join(binDir, bin)
	target, err := runnerLocalPath(root, link)
	if err != nil {
		return result, runnerRefusal("npm executable is not linked to a checked package")
	}
	matches := 0
	for key := range lock {
		dir := filepath.Join(root, filepath.FromSlash(key))
		p, err := npmReadManifest(dir)
		if err != nil {
			continue
		}
		bins, err := npmManifestBins(p)
		if err != nil {
			return result, err
		}
		file := bins[bin]
		if file == "" || !filepath.IsLocal(filepath.FromSlash(file)) {
			continue
		}
		owner, err := runnerLocalPath(dir, filepath.Join(dir, filepath.FromSlash(file)))
		if err == nil && owner == target {
			if requireRequested && !selected[p.Name] && len(input.specs) == 1 && input.bin == "" {
				return result, runnerRefusal("npm executable owner does not match the requested package")
			}
			matches++
		}
	}
	if matches != 1 {
		return result, runnerRefusal("cannot verify a unique npm executable owner")
	}
	result.bin = target
	return result, nil
}

func npmRunnerClosure(lock map[string]npmRunPackage, roots map[string]bool) map[string]npmRunPackage {
	out := make(map[string]npmRunPackage)
	var visit func(key string)
	visit = func(key string) {
		if _, visited := out[key]; visited {
			return
		}
		p, ok := lock[key]
		if !ok {
			return
		}
		out[key] = p
		for _, deps := range []map[string]string{p.Dependencies, p.OptionalDependencies, p.PeerDependencies} {
			for name := range deps {
				base := key
				for {
					candidate := "node_modules/" + name
					if base != "" {
						candidate = base + "/" + candidate
					}
					if _, ok := lock[candidate]; ok {
						visit(candidate)
						break
					}
					i := strings.LastIndex(base, "/node_modules/")
					if i < 0 {
						if base == "" {
							break
						}
						base = ""
					} else {
						base = base[:i]
					}
				}
			}
		}
	}
	for name := range roots {
		visit("node_modules/" + name)
	}
	return out
}

func npmManifestBins(p npmRunPackage) (map[string]string, error) {
	if len(p.Bin) == 0 || string(p.Bin) == "null" {
		return nil, nil
	}
	var path string
	if json.Unmarshal(p.Bin, &path) == nil {
		return map[string]string{filepath.Base(p.Name): path}, nil
	}
	var bins map[string]string
	if err := json.Unmarshal(p.Bin, &bins); err != nil {
		return nil, fmt.Errorf("cannot read npm package executable map: %w", err)
	}
	return bins, nil
}

func npmDefaultBin(name string, bins map[string]string) string {
	if bin := filepath.Base(name); bins[bin] != "" {
		return bin
	}
	var first, file string
	for bin, path := range bins {
		if first == "" || bin < first {
			first = bin
		}
		if file != "" && path != file {
			return ""
		}
		file = path
	}
	return first
}
