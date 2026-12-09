package installproxy

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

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
	const maxRC = 1 << 20
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxRC {
		return errors.New("cannot safely inspect Yarn's RC file")
	}
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot safely inspect Yarn's RC file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxRC+1))
	if err != nil || len(data) > maxRC {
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
