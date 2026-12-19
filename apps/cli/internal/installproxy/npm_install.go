package installproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// NpmInstallSettings comes from the same local query used for planning and
// for proxy TLS setup. Never pass the raw listing to user diagnostics.
type NpmInstallSettings struct {
	Global, LockDisabled, SaveDisabled, LockOnly, DryRun bool
	ProjectConfig, UserConfig, GlobalConfig              string
	Cache, Prefix                                        string // "" when npm's redaction hides them
	ConfigHidden                                         bool   // npm redacted the user or global config path past recovery
	values                                               map[string]json.RawMessage
}

func (s NpmInstallSettings) Network(dir string) (ToolConfig, error) {
	raw, err := json.Marshal(s.values)
	if err != nil {
		return ToolConfig{}, errors.New("cannot interpret the effective npm TLS configuration")
	}
	return parseNpmNetworkSettings(raw, dir)
}

// ReadNpmInstallSettings uses long text output rather than JSON because npm
// only reports the active project config file path in this format.
// Config list never resolves packages. It rejects workspace selectors, so
// omit those selection-only arguments while preserving the config flags.
func ReadNpmInstallSettings(ctx context.Context, env Env, dir, npm string, args []string) (NpmInstallSettings, error) {
	out, err := runNpmInstallProbe(ctx, env, dir, npm, args, []string{"config", "list"}, "--long")
	if err != nil {
		return NpmInstallSettings{}, errors.New("cannot read the effective npm configuration")
	}
	return parseNpmInstallSettings(out)
}

// ReadNpmProjectRoot delegates workspace and local-prefix resolution to npm.
// Only use the result as a project directory for a non-global install.
func ReadNpmProjectRoot(ctx context.Context, env Env, dir, npm string, args []string) (string, error) {
	out, err := runNpmInstallProbe(ctx, env, dir, npm, args, []string{"prefix"})
	root := strings.TrimSuffix(strings.TrimSuffix(string(out), "\n"), "\r")
	root, ok := unredactNpmPath(filepath.Clean(root))
	if err != nil || !ok || !filepath.IsAbs(root) || strings.ContainsAny(root, "\r\n\x00") {
		return "", errors.New("cannot determine the effective npm project root")
	}
	return root, nil
}

// npm replaces these in everything it prints, paths included, with ***
// (@npmcli/redact). A UUID-shaped directory name is the common victim.
var (
	npmSecretPattern = regexp.MustCompile(`(?i)\b(npms?_)[a-zA-Z0-9]{36,48}\b`)
	npmUUIDPattern   = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
)

// unredactNpmPath recovers a path npm printed redacted. Each redacted
// segment is matched against the entries of its directory; when several
// match, only a candidate whose whole path exists counts, and it must be the
// only one. Otherwise it fails.
func unredactNpmPath(p string) (string, bool) {
	if !strings.Contains(p, "***") {
		return p, true
	}
	if !filepath.IsAbs(p) {
		return "", false
	}
	root := filepath.VolumeName(p) + string(filepath.Separator)
	found := unredactFrom(root, strings.Split(p[len(root):], string(filepath.Separator)))
	if len(found) != 1 {
		return "", false
	}
	return found[0], true
}

// unredactFrom returns the paths under dir that segs can name. With more
// than one candidate it keeps only those that exist.
func unredactFrom(dir string, segs []string) []string {
	for i, seg := range segs {
		if !strings.Contains(seg, "***") {
			dir = filepath.Join(dir, seg)
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil
		}
		var found []string
		for _, e := range entries {
			if npmUUIDPattern.ReplaceAllString(npmSecretPattern.ReplaceAllString(e.Name(), "npm_***"), "***") == seg {
				found = append(found, unredactFrom(filepath.Join(dir, e.Name()), segs[i+1:])...)
			}
		}
		if len(found) > 1 {
			found = slices.DeleteFunc(found, func(c string) bool { _, err := os.Lstat(c); return err != nil })
		}
		return found
	}
	return []string{dir}
}

func runNpmInstallProbe(ctx context.Context, env Env, dir, npm string, args, query []string, flags ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query = append(query, npmInstallProbeArgs(args)...)
	query = append(query, flags...)
	query = append(query, "--json=false", "--logs-max=0", "--update-notifier=false")
	cmd := exec.CommandContext(ctx, npm, query...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = dir, env, time.Second
	return cmd.Output()
}

// Config and prefix reject explicit workspace selectors, which choose
// members but do not change npm's project root. Disabling workspaces
// does change prefix resolution, so preserve that setting.
func npmInstallProbeArgs(args []string) []string {
	filtered := make([]string, 0, len(args))
	var workspacesDisabled bool
	for i := 0; i < len(args) && args[i] != "--"; i++ {
		arg := args[i]
		flag, value, inline := strings.Cut(arg, "=")
		switch flag {
		case "--workspace", "-w":
			if !inline && i+1 < len(args) && args[i+1] != "--" {
				i++
			}
		case "--workspaces", "--ws", "-ws", "--no-workspaces", "--no-ws":
			if !inline && i+1 < len(args) && (args[i+1] == "true" || args[i+1] == "false") {
				i++
				value = args[i]
			}
			workspacesDisabled = value == "false"
			if strings.HasPrefix(flag, "--no-") {
				workspacesDisabled = !workspacesDisabled
			}
		case "--include-workspace-root", "--no-include-workspace-root", "--iwr", "-iwr":
			if !inline && i+1 < len(args) && (args[i+1] == "true" || args[i+1] == "false") {
				i++
			}
		default:
			filtered = append(filtered, arg)
		}
	}
	if workspacesDisabled {
		filtered = append(filtered, "--workspaces=false")
	}
	return filtered
}

func parseNpmInstallSettings(out []byte) (NpmInstallSettings, error) {
	bad := errors.New("cannot interpret the effective npm install configuration")
	s := NpmInstallSettings{values: map[string]json.RawMessage{}}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, `; "publishConfig" from `) {
			break // package.json publish settings are not install settings
		}
		if source, ok := strings.CutPrefix(line, `; "project" config from `); ok {
			if s.ProjectConfig, ok = unredactNpmPath(source); !ok {
				return NpmInstallSettings{}, bad
			}
		}
		key, val, ok := strings.Cut(line, " = ")
		if !ok || strings.HasPrefix(line, ";") {
			continue
		}
		switch key {
		case "global", "location", "package-lock", "package-lock-only", "dry-run", "save", "userconfig", "globalconfig",
			"cafile", "ca", "strict-ssl", "proxy", "https-proxy", "noproxy", "cache", "prefix":
			var value json.RawMessage
			dec := json.NewDecoder(bytes.NewBufferString(val))
			if err := dec.Decode(&value); err != nil {
				if key == "proxy" || key == "https-proxy" {
					continue // Network refuses missing or protected proxy values.
				}
				return NpmInstallSettings{}, bad
			}
			s.values[key] = value
		}
	}
	var location string
	var global, lock, save *bool
	if json.Unmarshal(s.values["location"], &location) != nil || location == "" ||
		json.Unmarshal(s.values["global"], &global) != nil || global == nil ||
		json.Unmarshal(s.values["package-lock"], &lock) != nil || lock == nil ||
		json.Unmarshal(s.values["save"], &save) != nil || save == nil {
		return NpmInstallSettings{}, bad
	}
	// These are only needed to replay a global config from scratch, which
	// refuses when npm's redaction hid one (ConfigHidden).
	if raw := s.values["userconfig"]; raw != nil && json.Unmarshal(raw, &s.UserConfig) != nil {
		return NpmInstallSettings{}, bad
	}
	if raw := s.values["globalconfig"]; raw != nil && json.Unmarshal(raw, &s.GlobalConfig) != nil {
		return NpmInstallSettings{}, bad
	}
	if !unredact(&s.UserConfig) || !unredact(&s.GlobalConfig) {
		s.UserConfig, s.GlobalConfig, s.ConfigHidden = "", "", true
	}
	// Only the npx runner uses these, and it refuses an empty one.
	if json.Unmarshal(s.values["cache"], &s.Cache) != nil || !unredact(&s.Cache) {
		s.Cache = ""
	}
	if json.Unmarshal(s.values["prefix"], &s.Prefix) != nil || !unredact(&s.Prefix) {
		s.Prefix = ""
	}
	s.Global = *global || location == "global"
	s.LockDisabled, s.SaveDisabled = !*lock, !*save
	if raw := s.values["package-lock-only"]; raw != nil && json.Unmarshal(raw, &s.LockOnly) != nil {
		return NpmInstallSettings{}, bad
	}
	if raw := s.values["dry-run"]; raw != nil && json.Unmarshal(raw, &s.DryRun) != nil {
		return NpmInstallSettings{}, bad
	}
	return s, nil
}

func unredact(path *string) bool {
	var ok bool
	*path, ok = unredactNpmPath(*path)
	return ok
}
