package installproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Accept the direct entry point of an installed @yarnpkg/cli-dist package,
// not executables that choose Yarn at runtime (Corepack, shell launchers
// or a checkout's own tool). As with other tools, PATH itself is trusted.
func standaloneYarn(dir, bin, home string) (string, error) {
	refused := errors.New("install proxy requires standalone Yarn 4 from @yarnpkg/cli-dist on PATH, not a project launcher or Corepack")
	if !filepath.IsAbs(bin) {
		return "", refused
	}
	path, err := filepath.EvalSymlinks(bin)
	if err != nil || filepath.Base(path) != "yarn.js" || filepath.Base(filepath.Dir(path)) != "bin" {
		return "", refused
	}
	physical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", refused
	}
	home = filepath.Clean(home)
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		home = resolved
	}
	if root := yarnLauncherRoot(physical, home); root != "" {
		for _, candidate := range []string{bin, path} {
			rel, err := filepath.Rel(root, candidate)
			if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return "", refused
			}
		}
	}

	var manifest struct {
		Name    string            `json:"name"`
		Version string            `json:"version"`
		Bin     map[string]string `json:"bin"`
	}
	meta, err := readYarnFile(filepath.Join(filepath.Dir(filepath.Dir(path)), "package.json"), 64<<10)
	if err != nil || json.Unmarshal(meta, &manifest) != nil || manifest.Name != "@yarnpkg/cli-dist" ||
		!strings.HasPrefix(manifest.Version, "4.") || manifest.Bin["yarn"] != "bin/yarn.js" {
		return "", refused
	}
	const preamble = "#!/usr/bin/env node\n/* eslint-disable */\n//prettier-ignore\n(()=>{"
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
		return "", refused
	}
	f, err := os.Open(path)
	if err != nil {
		return "", refused
	}
	defer f.Close()
	head := make([]byte, len(preamble))
	if _, err := io.ReadFull(f, head); err != nil || string(head) != preamble {
		return "", refused
	}
	return path, nil
}

// The outermost marked ancestor covers all the enclosing projects.
// At home, only a manifest or lockfile marks a project.
func yarnLauncherRoot(dir, home string) string {
	var project string
	for _, base := range ancestors(dir) {
		if base == filepath.Dir(base) {
			break
		}
		if base != home && yarnGitMarker(base) {
			project = base
			continue
		}
		for _, marker := range []string{"package.json", ".yarnrc.yml", "yarn.lock"} {
			if base == home && marker == ".yarnrc.yml" {
				continue // The home RC is global, not a project marker.
			}
			if _, err := os.Stat(filepath.Join(base, marker)); !errors.Is(err, os.ErrNotExist) {
				project = base
				break
			}
		}
		if base == home {
			break
		}
	}
	return project
}

func yarnGitMarker(base string) bool {
	git := filepath.Join(base, ".git")
	info, err := os.Stat(git)
	if err != nil {
		return false
	}
	if !info.IsDir() {
		data, err := readYarnFile(git, 4096)
		target, ok := strings.CutPrefix(strings.TrimRight(string(data), "\r\n"), "gitdir: ")
		if err != nil || !ok || target == "" || strings.ContainsAny(target, "\r\n\x00") {
			return false
		}
		git = target
		if !filepath.IsAbs(git) {
			git = filepath.Join(base, git)
		}
	}
	head, err := os.Stat(filepath.Join(git, "HEAD"))
	return err == nil && head.Mode().IsRegular()
}

func readYarnFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("cannot safely inspect Yarn configuration")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("cannot safely inspect Yarn configuration")
	}
	return data, nil
}

// Yarn's config command loads plugins and can hand off to yarnPath.
// Check both the home and ancestor files before running that command.
func verifyYarnProbeConfig(env Env, dir string) error {
	rc := ".yarnrc.yml"
	var rcSet bool
	for _, entry := range env {
		key, value, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "YARN_RC_FILENAME":
			if rcSet && rc != value {
				return errors.New("ambiguous YARN_RC_FILENAME")
			}
			rc, rcSet = value, true
		case "YARN_YARN_PATH", "YARN_PLUGINS":
			if value != "" {
				return errors.New("cannot safely probe executable Yarn configuration")
			}
		}
	}
	if rc == "" || rc == "." || rc == ".." || strings.ContainsAny(rc, "/\\") {
		return errors.New("cannot safely resolve YARN_RC_FILENAME")
	}

	home := env.Get("HOME")
	if !filepath.IsAbs(home) {
		return errors.New("cannot identify Yarn's home configuration directory")
	}
	physical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return errors.New("cannot resolve Yarn's working directory")
	}
	dirs := append(ancestors(physical), home)
	if physical != dir {
		dirs = append(dirs, ancestors(dir)...)
	}
	seen := make(map[string]bool, len(dirs))
	for _, base := range dirs {
		file := filepath.Join(base, rc)
		if seen[file] {
			continue
		}
		seen[file] = true
		if err := verifyYarnRC(file); err != nil {
			return err
		}
	}
	return nil
}

func verifyYarnRC(path string) error {
	data, err := readYarnFile(path, 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("cannot safely inspect Yarn's RC file")
	}
	d := yaml.NewDecoder(bytes.NewReader(data))
	var config map[string]any
	if err := d.Decode(&config); errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return errors.New("cannot interpret Yarn's RC file before probing")
	}
	// Decode the mapping so YAML aliases and merge keys cannot hide a
	// setting. Refuse extra documents rather than guessing which wins.
	if err := d.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return errors.New("cannot interpret Yarn's RC file before probing")
	}
	for key := range config {
		switch strings.ToLower(key) {
		case "yarnpath", "plugins":
			return errors.New("cannot safely probe Yarn with yarnPath or plugins configured")
		}
	}
	return nil
}
