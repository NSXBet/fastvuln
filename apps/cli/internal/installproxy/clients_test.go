package installproxy

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The hosts of TestClientsEnforceTheNameConstraints. No client resolves
// them: behind a proxy the name goes into the CONNECT request.
const (
	insideHost  = "registry.fastvuln.test"
	outsideHost = "outside.fastvuln.test"
)

// realClient is a package manager, or the runtime of one, run for real
// behind the proxy with the environment ChildEnv builds.
type realClient struct {
	name string
	// setup returns the command line for a registry at base (an https URL
	// without a trailing slash), or skips the test when the client is not
	// installed.
	setup func(t *testing.T, dir string) func(base string) []string
	// asks is the path the client requests first.
	asks string
}

var realClients = []realClient{
	{
		name: "npm",
		asks: "/clean",
		setup: func(t *testing.T, _ string) func(string) []string {
			npm := need(t, "npm")
			return func(base string) []string {
				return []string{npm, "view", "clean", "version", "--registry", base + "/", "--fetch-retries=0", "--loglevel=error"}
			}
		},
	},
	{
		// fetch in Node, which install scripts use: it goes through the
		// proxy because of NODE_USE_ENV_PROXY, and trusts the authority
		// because of NODE_EXTRA_CA_CERTS.
		name: "node",
		asks: "/clean",
		setup: func(t *testing.T, _ string) func(string) []string {
			node := need(t, "node")
			const script = `fetch(process.argv[1]).then(r => r.text()).then(t => console.log(t.length), e => { console.error(e, e.cause); process.exit(1) })`
			return func(base string) []string { return []string{node, "-e", script, base + "/clean"} }
		},
	},
	{
		name: "pip",
		asks: "/simple/clean/",
		setup: func(t *testing.T, dir string) func(string) []string {
			python := need(t, "python3")
			// A virtual environment brings a pip of its own.
			venv := filepath.Join(dir, "venv")
			if out, err := exec.Command(python, "-m", "venv", venv).CombinedOutput(); err != nil {
				missing(t, "pip", fmt.Sprintf("python3 -m venv: %v\n%s", err, out))
			}
			pip := filepath.Join(venv, "bin", "pip")
			return func(base string) []string {
				return []string{pip, "download", "--no-deps", "--no-cache-dir", "--disable-pip-version-check", "--retries", "0", "--timeout", "15",
					"--index-url", base + "/simple/", "-d", filepath.Join(dir, "out"), "clean==1.0.0"}
			}
		},
	},
	{
		name: "pnpm",
		asks: "/clean",
		setup: func(t *testing.T, _ string) func(string) []string {
			pnpm := need(t, "pnpm")
			return func(base string) []string {
				return []string{pnpm, "add", "clean@1.0.0", "--registry", base + "/", "--fetch-retries=0", "--ignore-scripts"}
			}
		},
	},
	{
		name: "yarn",
		asks: "/clean",
		setup: func(t *testing.T, dir string) func(string) []string {
			yarn := need(t, "yarn")
			// "yarn npm" exists from Yarn 2 on; a runner may ship Yarn 1.
			if out, err := exec.Command(yarn, "--version").Output(); err != nil || strings.HasPrefix(string(out), "1.") {
				missing(t, "yarn", fmt.Sprintf("needs Yarn 2 or later, found %q (%v)", strings.TrimSpace(string(out)), err))
			}
			if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"probe"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			return func(base string) []string {
				return []string{yarn, "npm", "info", "clean", "--fields", "version"}
			}
		},
	},
	{
		name: "bun",
		asks: "/clean",
		setup: func(t *testing.T, dir string) func(string) []string {
			bun := need(t, "bun")
			if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"probe","dependencies":{"clean":"1.0.0"}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			return func(base string) []string {
				return []string{bun, "install", "--registry", base + "/", "--ignore-scripts", "--no-cache"}
			}
		},
	},

	{
		name: "poetry",
		asks: "/simple/clean/",
		setup: func(t *testing.T, dir string) func(string) []string {
			poetry := need(t, "poetry")
			return func(base string) []string {
				project := `[project]
name = "probe"
version = "1.0.0"
requires-python = ">=3.9"
dependencies = ["clean==1.0.0"]

[[tool.poetry.source]]
name = "fixture"
url = "` + base + `/simple/"
priority = "primary"
`
				if err := os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte(project), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{poetry, "--no-plugins", "lock"}
			}
		},
	},

	{
		name: "uv",
		asks: "/simple/clean/",
		setup: func(t *testing.T, dir string) func(string) []string {
			uv := need(t, "uv")
			requirements := filepath.Join(dir, "requirements.in")
			if err := os.WriteFile(requirements, []byte("clean==1.0.0\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return func(base string) []string {
				return []string{uv, "pip", "compile", requirements, "--no-cache", "--no-config", "--index-url", base + "/simple/"}
			}
		},
	},
}

// required are the clients that must be there (FASTVULN_REQUIRE_CLIENTS, a
// comma list or "all"): the end-to-end task sets it, so that a missing
// client fails there and is skipped elsewhere.
func required(name string) bool {
	list := os.Getenv("FASTVULN_REQUIRE_CLIENTS")
	return list == "all" || slices.Contains(strings.Split(list, ","), name)
}

func missing(t *testing.T, name, why string) {
	t.Helper()
	if required(name) {
		t.Fatalf("%s is required (FASTVULN_REQUIRE_CLIENTS) and cannot run: %s", name, why)
	}
	t.Skipf("%s cannot run: %s", name, why)
}

func need(t *testing.T, program string) string {
	t.Helper()
	path, err := exec.LookPath(program)
	if err != nil {
		missing(t, t.Name()[strings.LastIndex(t.Name(), "/")+1:], program+" is not on PATH")
	}
	return path
}

// Name constraints are only as good as the client that reads them, and the
// tests of ca_test.go only ask Go. This runs the real clients: the proxy
// presents each a certificate for a host outside the constraints, signed
// by the same intermediate, and the client has to refuse the handshake.
// The same client is first shown to accept a host inside them, so that a
// refusal is the constraint at work and not a client that trusts nothing.
func TestClientsEnforceTheNameConstraints(t *testing.T) {
	if testing.Short() {
		t.Skip("runs real package managers")
	}
	for _, client := range realClients {
		t.Run(client.name, func(t *testing.T) {
			dir := t.TempDir()
			command := client.setup(t, dir)

			reg := newNamedRegistry(t, insideHost)
			reg.serves("/clean", `{"name":"clean","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"clean","version":"1.0.0","dist":{"tarball":"https://`+insideHost+`/clean/-/clean-1.0.0.tgz"}}}}`)
			reg.serves("/simple/clean/", "<!DOCTYPE html><html><body></body></html>")

			// The authority is made for the inside host alone. The proxy
			// intercepts both, and signs for both: sign, not Leaf, which
			// would refuse the outside host before any client saw it.
			authority, err := NewAuthority([]string{insideHost})
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var log []string
			d := &decider{}
			p := start(t, Config{
				Hosts:     []Host{{Name: insideHost, Kind: KindAny}, {Name: outsideHost, Kind: KindAny}},
				Decide:    d.decide,
				Roots:     roots(reg),
				dial:      dialTo(reg),
				authority: authority,
				leaf:      authority.sign,
				Logf: func(format string, args ...any) {
					mu.Lock()
					defer mu.Unlock()
					log = append(log, fmt.Sprintf(format, args...))
				},
			})

			// The environment a wrapper would give the client, from a clean
			// one: nothing of this machine's configuration.
			home := filepath.Join(dir, "home")
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("TMPDIR", dir)
			base := Env{
				"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + dir, "LANG=C",
				"npm_config_cache=" + filepath.Join(dir, "npm-cache"), "npm_config_userconfig=" + filepath.Join(dir, "npmrc"),
				"npm_config_update_notifier=false",
				"PIP_CONFIG_FILE=" + os.DevNull, "UV_PYTHON_DOWNLOADS=never", "UV_HTTP_RETRIES=0", "COREPACK_ENABLE_NETWORK=0",
			}
			trust, err := WriteTrust(base, Settings{}, "", authority.CertPEM())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = trust.Remove() })
			user := Settings{}
			if client.name == "yarn" {
				user.Manager.noProxyTool = "yarn"
			}
			env := ChildEnv(base, p.URL(), trust, p.cfg.Hosts, user)

			run := func(host string) string {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				defer cancel()
				args := command("https://" + host)
				cmd := exec.CommandContext(ctx, args[0], args[1:]...)
				cmd.Env, cmd.Dir = append(slices.Clone(env), "YARN_NPM_REGISTRY_SERVER=https://"+host, "YARN_HTTP_RETRY=0", "YARN_ENABLE_TELEMETRY=0", "NO_TELEMETRY=1", "npm_config_manage_package_manager_versions=false", "POETRY_VIRTUALENVS_CREATE=false"), dir
				out, _ := cmd.CombinedOutput()
				return string(out)
			}
			handshakeErrors := func(host string) int {
				mu.Lock()
				defer mu.Unlock()
				n := 0
				for _, line := range log {
					if strings.HasPrefix(line, "error "+host+":443: TLS handshake") {
						n++
					}
				}
				return n
			}

			// Inside the constraints: the handshake succeeds and the request
			// arrives. That also shows the client sent the secret of the
			// proxy with its CONNECT: without it there is no tunnel.
			out := run(insideHost)
			if !slices.Contains(reg.asked(), insideHost+client.asks) {
				t.Fatalf("%s did not reach a host inside the constraints (the registry saw %v):\n%s", client.name, reg.asked(), out)
			}
			if n := handshakeErrors(insideHost); n != 0 {
				t.Errorf("%d failed handshakes for the inside host", n)
			}

			// Outside them: the same chain, another name. No request may
			// arrive, and the proxy must have seen the handshake refused.
			out = run(outsideHost)
			for _, asked := range reg.asked() {
				if strings.HasPrefix(asked, outsideHost) {
					t.Fatalf("%s accepted a certificate for a host outside the name constraints and sent %s:\n%s", client.name, asked, out)
				}
			}
			// On macOS pip trusts through the system (truststore): the TLS
			// handshake completes and the chain is judged after it, so the
			// proxy sees no failed handshake. The refusal is in the output.
			postHandshake := runtime.GOOS == "darwin" && client.name == "pip" &&
				strings.Contains(out, "problem confirming the ssl certificate")
			if handshakeErrors(outsideHost) == 0 && !postHandshake {
				mu.Lock()
				defer mu.Unlock()
				t.Fatalf("%s made no request to the outside host, but not for its certificate; the proxy logged:\n%s\nand the client said:\n%s", client.name, strings.Join(log, "\n"), out)
			}
			t.Logf("%s refused %s: %s", client.name, outsideHost, lastLines(out, 3))
		})
	}
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}
