package installproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/BurntSushi/toml"
)

// ReadManagerSettings loads the supported option layer before ChildEnv
// changes it. A setting the proxy cannot preserve is an error, never an
// invitation to connect directly or silently broaden the roots.
func ReadManagerSettings(ctx context.Context, env Env, dir, bin, tool string, args []string) (ToolConfig, error) {
	var flags []string
	var config ToolConfig
	var err error
	switch tool {
	case "pnpm":
		flags = []string{"--dir", "-C", "--workspace-root", "-w", "--global", "-g",
			"--config", "--userconfig", "--globalconfig", "--prefix", "--https-proxy", "--http-proxy", "--proxy", "--noproxy", "--no-proxy",
			"--ignore-workspace"}
	case "yarn":
		flags = []string{"--cwd", "--use-yarnrc", "--no-default-rc", "--proxy", "--https-proxy"}
	case "bun":
		flags = []string{"--cwd", "--config", "-c", "--ca", "--cafile", "--env-file",
			"--use-openssl-ca", "--use-bundled-ca", "--preload", "-r"}
	case "poetry":
		flags = []string{"--directory", "-C", "--project", "-P"}
	}
	for _, arg := range args {
		if tool == "bun" && arg == "--use-system-ca" && !leadingBunFlag(args, arg) {
			return config, errors.New("put --use-system-ca before the Bun subcommand")
		}
		key, _, _ := strings.Cut(arg, "=")
		if slices.Contains(flags, key) || (tool == "pnpm" && strings.HasPrefix(key, "--config.")) ||
			(len(key) > 2 && slices.Contains(flags, key[:2]) && !strings.HasPrefix(key, "--")) {
			return config, fmt.Errorf("cannot preserve %s network settings with %s", tool, key)
		}
	}
	switch tool {
	case "pnpm":
		config, err = readPnpm(ctx, env, dir, bin)
	case "yarn":
		config, err = readYarn(ctx, env, dir, bin)
	case "bun":
		err = verifyBunConfig(env, dir)
		if err == nil && !leadingBunFlag(args, "--no-env-file") {
			err = rejectBunDotenv(env, dir)
		}
	case "poetry":
		err = verifyPoetryConfig(env, dir)
	}
	config.noProxyTool = tool
	return config, err
}

func managerConfig(ctx context.Context, env Env, dir, bin, tool string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = dir, env, time.Second
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("cannot read the effective %s configuration", tool)
	}
	return out, nil
}

func readPnpm(ctx context.Context, env Env, dir, bin string) (ToolConfig, error) {
	if err := checkNodeProbeOptions(env); err != nil {
		return ToolConfig{}, err
	}
	// pnpm resolves config dependencies and runs pnpmfiles even for
	// config list. Force these settings at CLI precedence, including
	// over workspace settings, and disallow package-manager bootstrap.
	probe := setEnv(slices.Clone(env), "COREPACK_ENABLE_NETWORK", "0")
	out, err := managerConfig(ctx, probe, dir, bin, "pnpm", "config", "list", "--json",
		"--config.offline=true", "--config.ignore-pnpmfile=true",
		"--config.manage-package-manager-versions=false", "--config.config-dependencies=",
		"--config.update-notifier=false")
	if err != nil {
		return ToolConfig{}, err
	}
	var guards struct {
		Offline          bool    `json:"offline"`
		IgnorePnpmfile   bool    `json:"ignore-pnpmfile"`
		ManagePMVersions *bool   `json:"manage-package-manager-versions"`
		ConfigDeps       *string `json:"config-dependencies"`
	}
	if json.Unmarshal(out, &guards) != nil || !guards.Offline || !guards.IgnorePnpmfile ||
		guards.ManagePMVersions == nil || *guards.ManagePMVersions || guards.ConfigDeps == nil || *guards.ConfigDeps != "" {
		return ToolConfig{}, errors.New("cannot verify pnpm's offline configuration probe")
	}
	return parsePnpmSettings(out, env, dir)
}

func parsePnpmSettings(out []byte, env Env, dir string) (ToolConfig, error) {
	var values map[string]any
	if json.Unmarshal(out, &values) != nil || values == nil {
		return ToolConfig{}, errors.New("cannot interpret the effective pnpm configuration")
	}
	c := ToolConfig{CAFile: settingPath(env, dir, readString(values, "cafile"))}
	for key, value := range values {
		set := value != nil && value != ""
		// A registry-specific client cert, key, CA or verification
		// override cannot be passed to our single upstream transport.
		last := strings.LastIndexByte(key, ':')
		name, scoped := key[last+1:], last >= 0
		switch name {
		case "ca":
			if set && (scoped || !pnpmCAFromFile(value, c.CAFile)) {
				c.UnsupportedTrust = "pnpm inline ca"
			}
		case "cert", "certfile", "key", "keyfile":
			if set {
				c.UnsupportedTrust = "pnpm " + name
			}
		case "https-proxy", "http-proxy", "proxy":
			if value == false || value == "false" || value == "(protected)" || value == "[redacted]" {
				c.UnsupportedTrust = "pnpm " + name
			}
		case "local-address":
			if set {
				c.UnsupportedTrust = "pnpm local-address"
			}
		case "cafile":
			if set && scoped {
				c.UnsupportedTrust = "pnpm registry-specific cafile"
			}
		case "strict-ssl":
			if value == false || value == "false" {
				c.UnsupportedTrust = "pnpm strict-ssl=false"
			}
		}
	}
	c.Proxy = readString(values, "https-proxy", "proxy")
	c.HTTPProxy = readString(values, "http-proxy")
	c.NoProxy, c.NoProxySet = values["no-proxy"].(string)
	if !c.NoProxySet {
		c.NoProxy, c.NoProxySet = values["noproxy"].(string)
	}
	return c, nil
}

// pnpm reports the CA array after loading cafile. Accept that array only
// when it matches the file, so a separate inline or scoped CA cannot win.
func pnpmCAFromFile(value any, path string) bool {
	certs, ok := value.([]any)
	if !ok || len(certs) == 0 || path == "" {
		return false
	}
	bundle, err := readBundle(path)
	if err != nil {
		return false
	}
	const end = "-----END CERTIFICATE-----"
	parts := strings.Split(string(bundle), end)
	i := 0
	for _, part := range parts {
		if part = strings.TrimLeftFunc(part, unicode.IsSpace); part != "" {
			if i == len(certs) || certs[i] != part+end {
				return false
			}
			i++
		}
	}
	return i == len(certs)
}

func readYarn(ctx context.Context, env Env, dir, bin string) (ToolConfig, error) {
	if err := checkNodeProbeOptions(env); err != nil {
		return ToolConfig{}, err
	}
	if err := verifyYarnProbeConfig(env, dir); err != nil {
		return ToolConfig{}, err
	}
	standalone, err := standaloneYarn(dir, bin, env.Get("HOME"))
	if err != nil {
		return ToolConfig{}, err
	}
	probe := setEnv(slices.Clone(env), "COREPACK_ENABLE_NETWORK", "0")
	probe = setEnv(probe, "YARN_IGNORE_PATH", "1")
	probe = setEnv(probe, "YARN_ENABLE_NETWORK", "0")
	out, err := managerConfig(ctx, probe, dir, standalone, "Yarn", "config", "--json")
	if err != nil {
		return ToolConfig{}, errors.New("cannot read Yarn configuration (the install proxy requires modern Yarn)")
	}
	c := ToolConfig{}
	ssl, sawNetworkSettings := false, false
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var row struct {
			Key       string
			Effective any
		}
		if err := dec.Decode(&row); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return ToolConfig{}, errors.New("cannot interpret the effective Yarn configuration")
		}
		str, _ := row.Effective.(string)
		switch row.Key {
		case "httpProxy":
			c.HTTPProxy = str
		case "httpsProxy":
			c.Proxy = str
		case "httpsCaFilePath":
			c.CAFile = settingPath(env, dir, str)
		case "enableStrictSsl":
			ssl = row.Effective == true
		case "networkSettings":
			sawNetworkSettings = true
			// Settings on a hostname can override the top-level proxy,
			// including the one we set through the child's environment.
			if row.Effective != nil {
				c.UnsupportedTrust = "Yarn networkSettings"
			}
		case "httpsCertFilePath", "httpsKeyFilePath":
			if str != "" {
				c.UnsupportedTrust = "Yarn client TLS certificate"
			}
		}
	}
	if !ssl || !sawNetworkSettings {
		c.UnsupportedTrust = "Yarn TLS verification disabled or unsupported Yarn version"
	}
	return c, nil
}

// Only a leading flag unambiguously belongs to Bun, rather than to a
// script started by bun run.
func leadingBunFlag(args []string, flag string) bool {
	for _, arg := range args {
		if arg == flag {
			return true
		}
		if arg != "--no-env-file" && arg != "--use-system-ca" {
			return false
		}
	}
	return false
}

func rejectBunDotenv(env Env, dir string) error {
	names := []string{".env", ".env.local", ".env.development", ".env.production", ".env.test"}
	if mode := env.Get("NODE_ENV"); mode != "" && filepath.Base(mode) == mode {
		names = append(names, ".env."+mode)
	}
	// Installs use the project root, which may be above the working
	// directory. Do not parse or report values from a dotenv file.
	for _, base := range ancestors(dir) {
		for _, name := range names {
			if _, err := os.Lstat(filepath.Join(base, name)); !errors.Is(err, os.ErrNotExist) {
				return errors.New("cannot preserve Bun's dotenv network settings; use --no-env-file")
			}
		}
	}
	return nil
}

// verifyBunConfig rejects TLS overrides whose precedence or scope cannot
// be represented by NODE_EXTRA_CA_CERTS. Bun reads .npmrc as well as bunfig.
func verifyBunConfig(env Env, dir string) error {
	home := env.Get("HOME")
	config := env.Get("XDG_CONFIG_HOME")
	dirs := ancestors(dir)
	bunfigs := make([]string, 0, len(dirs)+2)
	npmrcs := make([]string, 0, len(dirs)+3)
	for _, base := range []string{home, config} {
		if base != "" {
			bunfigs = append(bunfigs, filepath.Join(base, ".bunfig.toml"))
			npmrcs = append(npmrcs, filepath.Join(base, ".npmrc"))
		}
	}
	if file := env.first("NPM_CONFIG_USERCONFIG", "npm_config_userconfig"); file != "" {
		npmrcs = append(npmrcs, settingPath(env, dir, file))
	}
	for _, base := range dirs {
		bunfigs = append(bunfigs, filepath.Join(base, "bunfig.toml"))
		npmrcs = append(npmrcs, filepath.Join(base, ".npmrc"))
	}
	for _, file := range bunfigs {
		data, err := os.ReadFile(file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return errors.New("cannot read Bun configuration")
		}
		var cfg struct {
			Install map[string]any
			Preload []string
		}
		if _, err := toml.Decode(string(data), &cfg); err != nil {
			return errors.New("cannot interpret Bun configuration")
		}
		if len(cfg.Preload) != 0 {
			return errors.New("cannot safely probe Bun with a configured preload")
		}
		for _, key := range []string{"ca", "cafile"} {
			if _, set := cfg.Install[key]; set {
				return errors.New("cannot preserve Bun's install CA override behind the proxy")
			}
		}
	}
	for _, file := range npmrcs {
		data, err := readBundle(file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return errors.New("cannot read Bun's npm configuration")
		}
		settings := parseINISections(data, "=")[""]
		for _, key := range []string{"ca", "ca[]", "cafile", "strict-ssl"} {
			if value, set := settings[key]; set && (key != "strict-ssl" || value != "true") {
				return errors.New("cannot preserve Bun's .npmrc TLS settings behind the proxy")
			}
		}
	}
	for _, name := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR", "BUN_USE_SYSTEM_CA", "BUN_OPTIONS"} {
		if env.Get(name) != "" {
			return fmt.Errorf("cannot preserve Bun's TLS roots with %s", name)
		}
	}
	return nil
}

// Poetry passes per-repository verify and client-cert options to Requests;
// these take precedence over REQUESTS_CA_BUNDLE. Do not override them.
func verifyPoetryConfig(env Env, dir string) error {
	config := env.Get("POETRY_CONFIG_DIR")
	if config == "" {
		switch runtime.GOOS {
		case "darwin":
			if home := env.Get("HOME"); home != "" {
				config = filepath.Join(home, "Library", "Application Support", "pypoetry")
			}
		case "windows":
			if base := env.Get("APPDATA"); base != "" {
				config = filepath.Join(base, "pypoetry")
			}
		default:
			if base := env.Get("XDG_CONFIG_HOME"); filepath.IsAbs(base) {
				config = filepath.Join(base, "pypoetry")
			} else if home := env.Get("HOME"); home != "" {
				config = filepath.Join(home, ".config", "pypoetry")
			}
		}
	}
	dirs := ancestors(dir)
	files := make([]string, 0, len(dirs)+2)
	if config != "" {
		files = append(files, filepath.Join(config, "config.toml"), filepath.Join(config, "auth.toml"))
	}
	for _, base := range dirs {
		files = append(files, filepath.Join(base, "poetry.toml"))
	}
	for _, entry := range env {
		if strings.HasPrefix(entry, "POETRY_CERTIFICATES_") {
			return errors.New("cannot preserve Poetry's repository TLS settings behind the proxy")
		}
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return errors.New("cannot read Poetry configuration")
		}
		var cfg struct{ Certificates map[string]any }
		if _, err := toml.Decode(string(data), &cfg); err != nil {
			return errors.New("cannot interpret Poetry configuration")
		}
		if len(cfg.Certificates) != 0 {
			return errors.New("cannot preserve Poetry's repository TLS settings behind the proxy")
		}
	}
	return nil
}

func ancestors(dir string) []string {
	var dirs []string
	for {
		dirs = append(dirs, dir)
		parent := filepath.Dir(dir)
		if parent == dir {
			return dirs
		}
		dir = parent
	}
}

func settingPath(env Env, dir, path string) string {
	path = expandHome(path, env.Get("HOME"))
	if path != "" && !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	return path
}

func readString(values map[string]any, keys ...string) string {
	for _, key := range keys {
		if s, ok := values[key].(string); ok && s != "" && s != "false" && s != "null" {
			return s
		}
	}
	return ""
}
