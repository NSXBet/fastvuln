package installproxy

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ReadDefaultRoots gets the default TLS bundle from the runtime the
// manager actually uses. An explicit CA replacement needs no runtime
// probe. Never guess a bundle from the machine's trust store.
func ReadDefaultRoots(ctx context.Context, env Env, dir, bin, tool string, args []string, user Settings) ([]byte, error) {
	if user.For(tool).CAFile != "" {
		return nil, nil
	}
	var out []byte
	var err error
	switch tool {
	case "npm", "npx", "pnpm", "yarn":
		if err := checkNodeProbeOptions(env); err != nil {
			return nil, err
		}
		node := scriptRuntime(env, bin, "node")
		if node == "" && tool == "npm" {
			node, err = reportedNpmNode(ctx, env, dir, bin)
			if err != nil {
				return nil, err
			}
		}
		if node == "" {
			return nil, fmt.Errorf("cannot identify %s's Node runtime; configure an explicit CA file", tool)
		}
		out, err = managerConfig(ctx, env, dir, node, tool+" TLS roots", "-e", printRuntimeRoots)
	case "bun":
		probe := []string{"--no-env-file", "--no-install"}
		if leadingBunFlag(args, "--use-system-ca") {
			probe = append(probe, "--use-system-ca")
		}
		// No project bunfig, preload or dotenv is needed to read this
		// runtime's roots. Resolve an extra file as the install would.
		neutral, mkErr := os.MkdirTemp("", "fastvuln-bun-roots-")
		if mkErr != nil {
			return nil, mkErr
		}
		defer os.RemoveAll(neutral)
		if f := env.Get("NODE_EXTRA_CA_CERTS"); f != "" {
			env = setEnv(slices.Clone(env), "NODE_EXTRA_CA_CERTS", settingPath(env, dir, f))
		}
		out, err = managerConfig(ctx, env, neutral, bin, "Bun TLS roots", append(probe, "-e", printRuntimeRoots)...)
	case "poetry":
		if env.first("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE") != "" {
			return nil, nil
		}
		python := scriptRuntime(env, bin, "python")
		if python == "" || env.Get("PYTHONPATH") != "" || env.Get("PYTHONHOME") != "" {
			return nil, errors.New("cannot identify Poetry's default Requests trust; set REQUESTS_CA_BUNDLE")
		}
		const script = "from requests.certs import where; import sys; sys.stdout.write(where())"
		var file []byte
		file, err = managerConfig(ctx, env, dir, python, "Poetry TLS roots", "-I", "-c", script)
		if err == nil {
			if path := strings.TrimSpace(string(file)); filepath.IsAbs(path) {
				out, err = readBundle(path)
			}
		}
	default:
		return nil, nil
	}
	if err != nil || !x509.NewCertPool().AppendCertsFromPEM(out) {
		return nil, fmt.Errorf("cannot reproduce %s default TLS roots; configure an explicit CA bundle", tool)
	}
	return out, nil
}

const printRuntimeRoots = `process.stdout.write(require("node:tls").getCACertificates("default").join("\n"))`

// Only root-related Node options may run before proxy startup. In
// particular a preload or an imported module must not run in a probe.
func checkNodeProbeOptions(env Env) error {
	for _, opt := range strings.Fields(env.Get("NODE_OPTIONS")) {
		switch opt {
		case "--use-system-ca", "--no-use-system-ca", "--use-bundled-ca":
		default:
			return errors.New("cannot safely probe with these NODE_OPTIONS")
		}
	}
	return nil
}

// Resolve direct interpreters and the usual env shebang. Unknown launchers
// may use a different interpreter or flags and must not be guessed.
func scriptRuntime(env Env, bin, family string) string {
	info, err := os.Stat(bin)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	f, err := os.Open(bin)
	if err != nil {
		return ""
	}
	defer f.Close()
	reader := bufio.NewReaderSize(f, 1024)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return ""
	}
	shebang, ok := strings.CutPrefix(string(line), "#!")
	if !ok {
		return ""
	}
	args := strings.Fields(shebang)
	if len(args) == 2 && args[0] == "/usr/bin/env" && runtimeName(args[1], family) && !strings.ContainsAny(args[1], "/\\") {
		if path, err := lookPath(env, args[1]); err == nil {
			return path
		}
	}
	if len(args) == 1 && filepath.IsAbs(args[0]) && runtimeName(filepath.Base(args[0]), family) {
		return args[0]
	}
	return ""
}

func runtimeName(name, family string) bool {
	name = strings.TrimSuffix(name, ".exe")
	if name == family {
		return true
	}
	if family != "python" {
		return false
	}
	suffix, ok := strings.CutPrefix(name, "python")
	return ok && suffix != "" && strings.Trim(suffix, "0123456789.") == ""
}

// npm prints process.execPath itself. This covers launchers that select
// their own Node rather than using the one first on PATH.
func reportedNpmNode(ctx context.Context, env Env, dir, bin string) (string, error) {
	out, err := managerConfig(ctx, env, dir, bin, "npm runtime", "config", "list", "--logs-max=0", "--update-notifier=false")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		if path, found := strings.CutPrefix(line, "; node bin location = "); found && filepath.IsAbs(path) {
			return path, nil
		}
	}
	return "", errors.New("cannot identify npm's Node runtime; configure an explicit CA file")
}
