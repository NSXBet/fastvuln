package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/NSXBet/fastvuln/apps/cli/internal/installproxy"
)

func TestPackageRunnerDispatch(t *testing.T) {
	tests := []struct {
		name      string
		tool      string
		args      []string
		ecosystem string
	}{
		{"npx positional", "npx", []string{"--yes", "demo@1.0.0", "--package", "child"}, "npm"},
		{"npx package", "npx", []string{"-p", "demo@1.0.0", "other-bin", "child"}, "npm"},
		{"npm exec positional", "npm", []string{"exec", "--yes", "--", "demo@1.0.0", "child"}, "npm"},
		{"npm exec with parseable shorthand", "npm", []string{"-p", "exec", "--yes", "--", "demo@1.0.0"}, "npm"},
		{"npm exec after split shorthand boolean", "npm", []string{"-p", "false", "exec", "--yes", "--", "demo@1.0.0"}, "npm"},
		{"npm exec after split long boolean", "npm", []string{"--offline", "true", "exec", "--yes", "--", "demo@1.0.0"}, "npm"},
		{"npm exec package", "npm", []string{"--package=demo@1.0.0", "x", "--", "other-bin", "child"}, "npm"},
		{"npm initializer", "npm", []string{"create", "demo@1.0.0", "--", "child"}, "npm"},
		{"uvx", "uvx", []string{"--from", "demo==1.0.0", "other-bin", "child"}, "PyPI"},
		{"uv tool", "uv", []string{"tool", "run", "--from", "demo==1.0.0", "other-bin", "child"}, "PyPI"},
		{"uv overlay", "uv", []string{"run", "--no-project", "--with", "demo==1.0.0", "python", "-V"}, "PyPI"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan, err := planInstall(tt.tool, tt.tool, tt.args, nil)
			if err != nil || plan == nil || plan.resolve == nil || plan.ecosystem != tt.ecosystem {
				t.Fatalf("want a %s package runner plan, got %+v, %v", tt.ecosystem, plan, err)
			}
		})
	}
}

// npm's JSON listing drops a path its redaction would change, such as a
// cache under a UUID-shaped directory; read it from the long listing.
func TestNpmRunnerConfigReadsRedactedCache(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	uuidDir := filepath.Join(base, "eaeaf492-4bfb-450c-8d2f-3a310c1e21b1")
	if err := os.Mkdir(uuidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	npm := fakePythonTool(t, `case "$*" in
*--long*) printf '%s\n' 'global = false' 'location = "user"' 'package-lock = true' 'save = true' 'cache = "`+base+`/***/cache"';;
*) printf '%s\n' '{"allow-git":"none","allow-remote":"none","allow-directory":"none","allow-file":"none",
"registry":"https://registry.npmjs.org/","prefix":"/usr/local","strict-ssl":true,"ca":null,"proxy":null,"https-proxy":null}';;
esac
`)
	s, err := npmRunnerConfig(t.Context(), npm, base, nil, nil)
	if err != nil || s.cache != filepath.Join(uuidDir, "cache") {
		t.Fatalf("cache %q, %v", s.cache, err)
	}
}

func TestNpmRunnerArgv(t *testing.T) {
	tests := []struct {
		kind               string
		args, specs, child []string
		bin                string
	}{
		{"npx", []string{"--yes", "a@1.0.0", "-p", "child"}, []string{"a@1.0.0"}, []string{"-p", "child"}, ""},
		{"npx", []string{"-p", "a@1.0.0", "--package=b", "other", "-p", "child"}, []string{"a@1.0.0", "b"}, []string{"-p", "child"}, "other"},
		{"exec", []string{"exec", "--yes", "--", "a@^1", "--package", "child"}, []string{"a@^1"}, []string{"--package", "child"}, ""},
		{"exec", []string{"-p", "exec", "--yes", "--", "a@^1"}, []string{"a@^1"}, nil, ""},
		{"exec", []string{"-p", "false", "exec", "--yes", "--", "a@^1"}, []string{"a@^1"}, nil, ""},
		{"exec", []string{"--package=a@1.0.0", "x", "--", "other", "child"}, []string{"a@1.0.0"}, []string{"child"}, "other"},
		{"init", []string{"create", "--yes", "@scope/name@beta", "--", "dir"}, []string{"@scope/create-name@beta"}, []string{"dir"}, ""},
		{"init", []string{"init", "@scope@2"}, []string{"@scope/create@2"}, nil, ""},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			args, err := parseNpmRunner(tt.kind, tt.args)
			if err != nil || !slices.Equal(args.specs, tt.specs) || !slices.Equal(args.child, tt.child) || args.bin != tt.bin {
				t.Fatalf("unexpected input %+v, error %v", args, err)
			}
			preview := npmRunnerPreviewArgs(args)
			i := slices.Index(preview, "--")
			for _, flag := range []string{"--ignore-scripts", "--package-lock-only", "--allow-git=none", "--allow-remote=none"} {
				if i < 0 || !slices.Contains(preview[:i], flag) {
					t.Fatalf("missing preview protection %s: %v", flag, preview)
				}
			}
			if preview[0] != "install" || !slices.Equal(preview[i+1:], tt.specs) {
				t.Fatalf("preview resolves unexpected packages: %v", preview)
			}
		})
	}
	for _, args := range [][]string{{"exec", "-c", "command"}, {"exec", "--prefix=/tmp", "a"}, {"exec", "git+https://127.0.0.1/repo"}, {"exec", "./pkg"}, {"exec", "a.tgz"}} {
		if _, err := planNpm("npm", args, nil); err == nil {
			t.Errorf("unsafe runner form accepted: %v", args)
		}
	}
}

func TestRunnerRegistryRejectsSecondOriginBeforeDial(t *testing.T) {
	var contacts atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { contacts.Add(1) }))
	defer other.Close()
	allowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/file", http.StatusFound)
	}))
	defer allowed.Close()
	registry, err := openRunnerRegistry([]string{"NO_PROXY=*"}, installproxy.ToolConfig{}, []string{allowed.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer registry.close()
	via, err := url.Parse(registry.proxy.URL())
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(via)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	resp, err := client.Get(allowed.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || contacts.Load() != 0 || registry.check(nil) == nil {
		t.Fatalf("redirect status %d, contacted forbidden origin %d times", resp.StatusCode, contacts.Load())
	}
	if resp, err := client.Get(strings.Replace(other.URL, "http:", "https:", 1)); err == nil {
		_ = resp.Body.Close()
		t.Fatal("a CONNECT to the unconfigured origin succeeded")
	}
}
