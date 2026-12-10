package installproxy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ToolConfig is what a tool's own configuration (its files and its own
// environment variables) says about the network: the settings the proxy
// has to override in the environment of the command, and so has to keep
// the meaning of itself.
type ToolConfig struct {
	// Proxy is the tool's proxy for every request, "" when it has none of
	// its own and uses the environment's.
	Proxy     string
	HTTPProxy string // explicit HTTP proxy for a tool with separate settings
	// NoProxy is the tool's own list of hosts reached directly;
	// NoProxySet says it has one.
	NoProxy    string
	NoProxySet bool
	// CAFile is the file of certificate authorities the tool trusts
	// instead of its default roots, "" for none.
	CAFile string
	// UnsupportedTrust names a TLS setting we cannot reproduce.
	UnsupportedTrust string
	noProxyTool      string
}

// Settings is what the user had configured for the tools the proxy knows.
type Settings struct {
	Npm          ToolConfig // npm and npx: .npmrc and npm_config_*
	Pip          ToolConfig // pip: pip.conf, PIP_PROXY and PIP_CERT
	Manager      ToolConfig // effective settings of a phase 2 manager
	DefaultRoots []byte     // the actual runtime bundle, including any additive roots
}

// For returns the configuration of a wrapped tool; the zero value for a
// tool without settings of its own (uv, uvx).
func (s Settings) For(tool string) ToolConfig {
	var c ToolConfig
	switch tool {
	case "npm", "npx":
		c = s.Npm
	case "pip":
		c = s.Pip
	case "pnpm", "yarn", "bun", "poetry":
		c = s.Manager
	}
	c.noProxyTool = tool
	return c
}

// ReadSettings reads the configuration of npm and pip as a command started
// in dir with env would see it. It reads the files; it does not run the
// tools. Command-line TLS settings, inline npm CAs and non-global pip
// certificate settings are refused rather than silently replaced.
func ReadSettings(env Env, dir string, npmGlobal bool) Settings {
	return Settings{Npm: npmConfig(env, dir, npmGlobal), Pip: pipConfig(env)}
}

// ReadNpmSettings asks the selected installation to resolve its own config
// layers. A PATH or prefix guess cannot find every builtin npmrc and can
// miss the global or workspace file npm actually loads.
func ReadNpmSettings(ctx context.Context, env Env, dir, npm string, global bool) (ToolConfig, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	args := []string{"config", "list", "--json", "--logs-max=0", "--update-notifier=false"}
	if global {
		args = append(args, "--global")
	}
	cmd := exec.CommandContext(ctx, npm, args...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = dir, env, time.Second
	out, err := cmd.Output()
	if err != nil {
		// The tool may have printed configuration values or credentials.
		return ToolConfig{}, errors.New("cannot read the effective npm configuration")
	}
	return parseNpmNetworkSettings(out, dir)
}

func parseNpmNetworkSettings(out []byte, dir string) (ToolConfig, error) {
	var cfg struct {
		CA        json.RawMessage `json:"ca"`
		CAFile    json.RawMessage `json:"cafile"`
		StrictSSL *bool           `json:"strict-ssl"`
		Proxy     json.RawMessage `json:"proxy"`
		HTTPS     json.RawMessage `json:"https-proxy"`
		NoProxy   json.RawMessage `json:"noproxy"`
	}
	var c ToolConfig
	if json.Unmarshal(out, &cfg) != nil || len(cfg.CA) == 0 || len(cfg.CAFile) == 0 || cfg.StrictSSL == nil ||
		json.Unmarshal(cfg.CAFile, &c.CAFile) != nil {
		return ToolConfig{}, errors.New("cannot interpret the effective npm TLS configuration")
	}
	switch {
	case string(cfg.CA) != "null":
		c.UnsupportedTrust = "inline npm ca"
	case !*cfg.StrictSSL:
		c.UnsupportedTrust = "npm strict-ssl=false"
	}
	// npm omits protected settings, including URLs with passwords. Do
	// not assume a missing value means unset and connect directly.
	proxy, err := npmProxyValue(cfg.Proxy)
	if err != nil {
		return ToolConfig{}, err
	}
	c.Proxy, err = npmProxyValue(cfg.HTTPS)
	if err != nil {
		return ToolConfig{}, err
	}
	if c.Proxy == "" {
		c.Proxy = proxy
	}
	if len(cfg.NoProxy) > 0 && json.Unmarshal(cfg.NoProxy, &c.NoProxy) != nil {
		var entries []string
		if json.Unmarshal(cfg.NoProxy, &entries) != nil {
			return ToolConfig{}, errors.New("cannot interpret the effective npm noproxy configuration")
		}
		c.NoProxy = strings.Join(entries, ",")
	}
	c.NoProxySet = c.NoProxy != ""
	if c.CAFile != "" && !filepath.IsAbs(c.CAFile) {
		c.CAFile = filepath.Join(dir, c.CAFile)
	}
	return c, nil
}

func npmProxyValue(raw json.RawMessage) (string, error) {
	if string(raw) == "false" {
		return "", nil
	}
	var value string
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil ||
		value == "(protected)" || value == "[redacted]" || strings.Contains(value, "***") {
		return "", errors.New("cannot read the effective npm proxy settings (a value may be protected)")
	}
	return value, nil
}

// npmConfig applies npm's order: its built-in defaults, the global file,
// the user's file, the project's file, then npm_config_* variables.
func npmConfig(env Env, dir string, global bool) ToolConfig {
	fromEnv := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		// npm reads these in any case, with "_" for "-", and skips empty
		// ones.
		if rest, ok := strings.CutPrefix(strings.ToLower(k), "npm_config_"); ok && v != "" {
			fromEnv[strings.ReplaceAll(rest, "_", "-")] = v
		}
	}
	home := env.Get("HOME")
	if home == "" {
		home = env.Get("USERPROFILE")
	}
	var files []string
	if f := fromEnv["globalconfig"]; f != "" {
		files = append(files, f)
	} else if prefix := npmPrefix(env, fromEnv); prefix != "" {
		files = append(files, filepath.Join(prefix, "etc", "npmrc"))
	}
	userFile := fromEnv["userconfig"]
	if userFile == "" && home != "" {
		userFile = filepath.Join(home, ".npmrc")
	}
	files = append(files, userFile)
	if project := filepath.Join(npmProjectDir(dir), ".npmrc"); !global && fromEnv["global"] != "true" && fromEnv["location"] != "global" && project != userFile {
		files = append(files, project)
	}

	settings := map[string]string{}
	for _, f := range files {
		for k, v := range readINI(f, "", "=") {
			settings[k] = expandEnv(v, env)
		}
	}
	for k, v := range fromEnv {
		settings[k] = v
	}

	var c ToolConfig
	for _, key := range []string{"ca", "ca[]"} {
		if v := settings[key]; v != "" && v != "null" {
			c.UnsupportedTrust = "inline npm ca"
		}
	}
	// npm sends everything through https-proxy when it is set, else through
	// proxy. "null" and "false" are how a file says none.
	for _, key := range []string{"https-proxy", "proxy"} {
		if v := settings[key]; v != "" && v != "null" && v != "false" && c.Proxy == "" {
			c.Proxy = v
		}
	}
	if v, ok := settings["noproxy"]; ok {
		c.NoProxy, c.NoProxySet = v, true
	}
	if v := settings["cafile"]; v != "" && v != "null" {
		c.CAFile = expandHome(v, home)
		if !filepath.IsAbs(c.CAFile) {
			c.CAFile = filepath.Join(dir, c.CAFile)
		}
	}
	return c
}

// npmPrefix is where npm keeps its global configuration: its prefix
// setting, or the directory above the bin directory node is in.
func npmPrefix(env Env, fromEnv map[string]string) string {
	if p := fromEnv["prefix"]; p != "" {
		return p
	}
	if p := env.Get("PREFIX"); p != "" {
		return p
	}
	node, err := lookPath(env, "node")
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(node); err == nil {
		node = resolved
	}
	return filepath.Dir(filepath.Dir(node))
}

// lookPath finds a program on the PATH of env.
func lookPath(env Env, name string) (string, error) {
	for _, dir := range filepath.SplitList(env.Get("PATH")) {
		if dir == "" {
			continue
		}
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return path, nil
		}
	}
	return "", exec.ErrNotFound
}

// npmProjectDir is the directory whose .npmrc npm reads for a command
// started in dir: the nearest one, going up, that holds a package.json or
// a node_modules; dir itself when none does.
func npmProjectDir(dir string) string {
	for d := dir; ; d = filepath.Dir(d) {
		for _, mark := range []string{"package.json", "node_modules"} {
			if _, err := os.Stat(filepath.Join(d, mark)); err == nil {
				return d
			}
		}
		if d == filepath.Dir(d) {
			return dir
		}
	}
}

// pipConfig applies pip's order: the files of the system, of the user and
// of the virtual environment, the file PIP_CONFIG_FILE names, then
// PIP_PROXY and PIP_CERT.
func pipConfig(env Env) ToolConfig {
	home := env.Get("HOME")
	var files []string
	if runtime.GOOS != "windows" {
		files = append(files, "/etc/xdg/pip/pip.conf", "/etc/pip.conf")
	}
	named := env.Get("PIP_CONFIG_FILE")
	_, namedErr := os.Stat(named)
	// An existing PIP_CONFIG_FILE suppresses the user files in pip.
	if home != "" && namedErr != nil {
		files = append(files, filepath.Join(home, ".pip", "pip.conf"))
		if runtime.GOOS == "darwin" {
			files = append(files, filepath.Join(home, "Library", "Application Support", "pip", "pip.conf"))
		}
		config := env.Get("XDG_CONFIG_HOME")
		if config == "" {
			config = filepath.Join(home, ".config")
		}
		files = append(files, filepath.Join(config, "pip", "pip.conf"))
	}
	if venv := env.Get("VIRTUAL_ENV"); venv != "" {
		files = append(files, filepath.Join(venv, "pip.conf"))
	}
	if f := named; f != "" {
		if f == os.DevNull {
			files = nil // pip then reads no file at all
		} else {
			files = append(files, f)
		}
	}
	settings := map[string]string{}
	var unsupported string
	for _, f := range files {
		sections := readINISections(f, "=:")
		for k, v := range sections["global"] {
			settings[k] = v
		}
		for name, values := range sections {
			if name != "global" && values["cert"] != "" {
				unsupported = "pip cert outside [global]"
			}
			if values["client-cert"] != "" {
				unsupported = "pip client-cert"
			}
		}
	}
	for key, name := range map[string]string{"proxy": "PIP_PROXY", "cert": "PIP_CERT"} {
		if v := env.Get(name); v != "" {
			settings[key] = v
		}
	}
	return ToolConfig{Proxy: settings["proxy"], CAFile: expandHome(settings["cert"], home), UnsupportedTrust: unsupported}
}

// readINI reads the keys of one section of an INI file ("" for the keys
// before any section, which is all of an .npmrc). A missing file has no
// keys. Keys are lower case; a value loses the quotes around it.
func readINI(path, section, delimiters string) map[string]string {
	return readINISections(path, delimiters)[section]
}

func readINISections(path, delimiters string) map[string]map[string]string {
	data, err := os.ReadFile(path)
	if err != nil || path == "" {
		return nil
	}
	return parseINISections(data, delimiters)
}

func parseINISections(data []byte, delimiters string) map[string]map[string]string {
	sections := map[string]map[string]string{}
	current := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			current = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		i := strings.IndexAny(line, delimiters)
		if i <= 0 {
			continue
		}
		key, value := strings.ToLower(strings.TrimSpace(line[:i])), strings.TrimSpace(line[i+1:])
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		if sections[current] == nil {
			sections[current] = map[string]string{}
		}
		sections[current][key] = value
	}
	return sections
}

// expandEnv replaces ${NAME} in an .npmrc value, as npm does.
func expandEnv(value string, env Env) string {
	var b strings.Builder
	for {
		start := strings.Index(value, "${")
		if start < 0 {
			break
		}
		end := strings.Index(value[start:], "}")
		if end < 0 {
			break
		}
		b.WriteString(value[:start])
		b.WriteString(env.Get(value[start+2 : start+end]))
		value = value[start+end+1:]
	}
	b.WriteString(value)
	return b.String()
}

func expandHome(path, home string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok && home != "" {
		return filepath.Join(home, rest)
	}
	return path
}
