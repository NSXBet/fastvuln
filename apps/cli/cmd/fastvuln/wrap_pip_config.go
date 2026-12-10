package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

type pipConfig map[string]map[string]string

func readPipConfig(ctx context.Context, bin string, pre, env []string) (pipConfig, error) {
	// Ask the same interpreter and isolation mode that will run the install.
	// Never print config values, which can include credentials.
	out, err := pipConfigList(ctx, bin, pre, env)
	if err != nil {
		return nil, pythonWrapperRefusal(fmt.Sprintf("cannot read pip configuration: %v", err))
	}
	return parsePipConfig(out)
}

func pipConfigList(ctx context.Context, bin string, pre, env []string) (string, error) {
	cmd := resolutionCommand(ctx, bin, append(slices.Clone(pre), "config", "list")...)
	cmd.Env = resolutionEnv(env)
	cmd.Stderr = &bytes.Buffer{}
	out, err := cmd.Output()
	return string(out), err
}

// readPipUpstream uses the selected pip's native file discovery and merges
// only the proxy keys. Unlike the install planner, proxy-only commands do
// not restrict unrelated pip configuration options.
func readPipUpstream(ctx context.Context, bin, sub string, env []string) (string, error) {
	out, err := pipConfigList(ctx, bin, []string{"--disable-pip-version-check"}, env)
	if err != nil {
		return "", errors.New("cannot read the effective pip proxy configuration")
	}
	settings := make(map[string]string)
	for line := range strings.SplitSeq(out, "\n") {
		key, raw, _ := strings.Cut(strings.TrimSuffix(line, "\r"), "=")
		if key != "global.proxy" && key != sub+".proxy" && key != ":env:.proxy" {
			continue
		}
		if len(raw) < 2 || (raw[0] != '\'' && raw[0] != '"') || raw[len(raw)-1] != raw[0] {
			return "", errors.New("cannot interpret the effective pip proxy configuration")
		}
		value, err := pipConfigValue(raw)
		if err != nil {
			return "", errors.New("cannot interpret the effective pip proxy configuration")
		}
		settings[key] = value
	}
	// pip applies [global], then the command section, then the environment.
	// It ignores empty values after merging the files in each section.
	for _, key := range []string{":env:.proxy", sub + ".proxy", "global.proxy"} {
		if settings[key] != "" {
			return settings[key], nil
		}
	}
	return "", nil
}

func parsePipConfig(out string) (pipConfig, error) {
	cfg := make(pipConfig)
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		key, raw, ok := strings.Cut(strings.TrimSuffix(line, "\r"), "=")
		section, opt, qualified := strings.Cut(key, ".")
		if !ok || !qualified || len(raw) < 2 || (raw[0] != '\'' && raw[0] != '"') || raw[len(raw)-1] != raw[0] {
			return nil, pythonWrapperRefusal("cannot parse pip configuration")
		}
		// pip treats section names as case-sensitive, unlike option names.
		if !slices.Contains([]string{"global", "install", "download", ":env:"}, section) {
			continue
		}
		opt = strings.ReplaceAll(strings.ToLower(opt), "_", "-")
		if opt == "config-file" || (section == "download" && opt == "dest") {
			continue // pip loaded the config and the wrapper supplies its own --dest.
		}
		if err := checkPipConfigOption("--" + opt); err != nil {
			return nil, err
		}
		if section == ":env:" {
			continue // The child inherits these with their native precedence.
		}
		value, err := pipConfigValue(raw)
		if err != nil {
			return nil, err
		}
		if cfg[section] == nil {
			cfg[section] = make(map[string]string)
		}
		cfg[section][opt] = value
	}
	return cfg, nil
}

func checkPipConfigOption(flag string) error {
	switch flag {
	case "--requirement":
		return pythonWrapperRefusal("pip configuration sets --requirement; remove it (unset PIP_REQUIREMENT if set) and run fastvuln pip install -r FILE")
	case "--constraint":
		return pythonWrapperRefusal("pip configuration sets --constraint; remove it (unset PIP_CONSTRAINT if set) and run fastvuln pip install -c FILE PACKAGE")
	case "--build-constraint", "--editable", "--group", "--requirements-from-script":
		return sourceRefusal("pip configuration sets " + flag + "; pass supported requirements explicitly on the command line")
	case "--python", "--isolated", "--only-deps":
		return pythonWrapperRefusal(fmt.Sprintf("pip configuration sets %s; remove it and pass it explicitly on the command line", flag))
	}
	if !slices.Contains(pipGlobalValues, flag) && !slices.Contains(pipInstallValues, flag) &&
		!slices.Contains(pipGlobalSwitches, flag) && !slices.Contains(pipInstallSwitches, flag) {
		return pythonWrapperRefusal(fmt.Sprintf("unsupported pip configuration option %s", flag))
	}
	return nil
}

// pip config list prints Python string representations. Decode their escapes
// without placing the values, which may include credentials, in diagnostics.
func pipConfigValue(raw string) (string, error) {
	quote := raw[0]
	var value strings.Builder
	for rest := raw[1 : len(raw)-1]; rest != ""; {
		r, _, next, err := strconv.UnquoteChar(rest, quote)
		if err != nil || r == 0 {
			return "", pythonWrapperRefusal("cannot decode a pip configuration value")
		}
		value.WriteRune(r)
		rest = next
	}
	return value.String(), nil
}

var pipTransportConfig = strings.Fields("cert client-cert trusted-host index-url extra-index-url no-index find-links " +
	"proxy no-proxy-env keyring-provider timeout retries resume-retries")

// downloadINI snapshots the file settings pip read and overlays install's
// transport defaults on download. A download-only setting must not add trust
// or replace the CA bundle. Environment and command-line options still win.
func (cfg pipConfig) downloadINI() string {
	settings := maps.Clone(cfg["download"])
	if settings == nil {
		settings = make(map[string]string)
	}
	changed := false
	for _, opt := range pipTransportConfig {
		value := cfg["install"][opt]
		_, downloadOnly := settings[opt]
		if value == "" && !downloadOnly {
			continue
		}
		if value == "" {
			value = cfg["global"][opt]
		}
		// An empty value masks a lower-priority download entry. pip drops
		// empty values after merging configuration files.
		settings[opt] = value
		changed = true
	}
	if !changed {
		return ""
	}
	var out strings.Builder
	for _, section := range []string{"global", "install", "download"} {
		values := cfg[section]
		if section == "download" {
			values = settings
		}
		if len(values) == 0 {
			continue
		}
		fmt.Fprintf(&out, "[%s]\n", section)
		for _, opt := range slices.Sorted(maps.Keys(values)) {
			value := strings.ReplaceAll(strings.ReplaceAll(values[opt], "\r\n", "\n"), "\r", "\n")
			fmt.Fprintf(&out, "%s = %s\n", opt, strings.ReplaceAll(value, "\n", "\n    "))
		}
	}
	return out.String()
}
