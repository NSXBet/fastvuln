package installproxy

import (
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func pemOf(label string) string {
	return "-----BEGIN CERTIFICATE-----\n" + label + "\n-----END CERTIFICATE-----\n"
}

// writeFiles writes name → content under a new directory and returns it.
func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// withSystemRoots makes file the root bundle of the system for one test.
func withSystemRoots(t *testing.T, file string) {
	t.Helper()
	saved := systemBundles
	systemBundles = []string{file}
	t.Cleanup(func() { systemBundles = saved })
}

func TestRootPoolUsesOnlyActiveToolTrust(t *testing.T) {
	files := map[string]string{}
	certs := map[string]*x509.Certificate{}
	for _, name := range []string{"system", "bundled", "npm", "pip", "requests", "ssl", "node"} {
		ca, err := NewAuthority([]string{"registry.example"})
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(ca.CertPEM())
		block, _ := pem.Decode(ca.CertPEM())
		certs[name], err = x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
	}
	files["invalid"] = "not a certificate"
	dir := writeFiles(t, files)
	in := func(name string) string { return filepath.Join(dir, name) }
	withSystemRoots(t, in("system"))
	t.Setenv("SSL_CERT_FILE", in("ssl"))
	user := Settings{Npm: ToolConfig{CAFile: in("npm")}, Pip: ToolConfig{CAFile: in("pip")}}
	for _, tc := range []struct {
		name, tool string
		env        Env
		user       Settings
		want       []string // nil when setup must fail
	}{
		{"npm replacement", "npm", Env{"NODE_EXTRA_CA_CERTS=" + in("node")}, user, []string{"npm"}},
		{"Node runtime roots and extra", "npx", Env{"NODE_EXTRA_CA_CERTS=" + in("node")}, Settings{
			DefaultRoots: joinPEM([]byte(files["bundled"]), []byte(files["node"])),
		}, []string{"bundled", "node"}},
		{"pip cert", "pip", Env{"SSL_CERT_FILE=" + in("ssl")}, user, []string{"pip"}},
		{"requests bundle wins over pip cert", "pip", Env{"REQUESTS_CA_BUNDLE=" + in("requests"), "CURL_CA_BUNDLE=" + in("ssl")}, user, []string{"requests"}},
		{"curl bundle is requests fallback", "pip", Env{"CURL_CA_BUNDLE=" + in("requests")}, user, []string{"requests"}},
		{"pnpm replacement", "pnpm", Env{"NODE_EXTRA_CA_CERTS=" + in("node")}, Settings{Manager: ToolConfig{CAFile: in("npm")}}, []string{"npm"}},
		{"Yarn replacement", "yarn", Env{"NODE_EXTRA_CA_CERTS=" + in("node")}, Settings{Manager: ToolConfig{CAFile: in("npm")}}, []string{"npm"}},
		{"Bun runtime roots and extra", "bun", Env{"NODE_EXTRA_CA_CERTS=" + in("node")}, Settings{
			DefaultRoots: joinPEM([]byte(files["bundled"]), []byte(files["node"])),
		}, []string{"bundled", "node"}},
		{"Poetry Requests replacement", "poetry", Env{"REQUESTS_CA_BUNDLE=" + in("requests"), "SSL_CERT_FILE=" + in("ssl")}, user, []string{"requests"}},
		{"uv replacement", "uv", Env{"SSL_CERT_FILE=" + in("ssl"), "REQUESTS_CA_BUNDLE=" + in("requests")}, user, []string{"ssl"}},
		{"npm default ignores system and process overrides", "npm", Env{}, Settings{DefaultRoots: []byte(files["bundled"])}, []string{"bundled"}},
		{"invalid configured bundle", "uvx", Env{"SSL_CERT_FILE=" + in("invalid")}, user, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, err := RootPool(tc.env, tc.user, tc.tool)
			if tc.want == nil {
				if err == nil {
					t.Fatal("unusable trust was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for name, cert := range certs {
				if _, err := cert.Verify(x509.VerifyOptions{Roots: pool}); (err == nil) != slices.Contains(tc.want, name) {
					t.Errorf("verify %s: %v, want roots %v", name, err, tc.want)
				}
			}
		})
	}
}

func TestChildEnv(t *testing.T) {
	trust := &Trust{CA: "/t/ca.pem", Files: map[string]string{
		"SSL_CERT_FILE":      "/t/roots-0.pem",
		"CURL_CA_BUNDLE":     "/t/roots-0.pem",
		"REQUESTS_CA_BUNDLE": "/t/roots-1.pem",
		"PIP_CERT":           "/t/roots-1.pem",
		"npm_config_cafile":  "/t/roots-2.pem",
	}}
	base := Env{
		"PATH=/usr/bin",
		"HTTPS_PROXY=http://corp:3128",
		"https_proxy=http://corp:3128",
		"NO_PROXY=localhost, registry.npmjs.org,.internal.example,*.pythonhosted.org,10.0.0.0/8",
		"NPM_CONFIG_CAFILE=/home/u/corp.pem",
		"SSL_CERT_FILE=/home/u/roots.pem",
		"NODE_EXTRA_CA_CERTS=/home/u/extra.pem",
	}
	hosts := DefaultHosts()
	const proxyURL = "http://fastvuln:secret@127.0.0.1:4000"
	got := Env(ChildEnv(base, proxyURL, trust, hosts, Settings{}))

	for key, want := range map[string]string{
		"PATH":                   "/usr/bin",
		"HTTP_PROXY":             proxyURL,
		"http_proxy":             proxyURL,
		"HTTPS_PROXY":            proxyURL,
		"https_proxy":            proxyURL,
		"npm_config_proxy":       proxyURL,
		"npm_config_https_proxy": proxyURL,
		"YARN_HTTP_PROXY":        proxyURL,
		"YARN_HTTPS_PROXY":       proxyURL,
		"PIP_PROXY":              proxyURL,
		// The entries for hosts the proxy does not intercept stay: those
		// hosts are still reached directly.
		"NO_PROXY":            "localhost,.internal.example,10.0.0.0/8",
		"no_proxy":            "",
		"npm_config_noproxy":  "localhost,.internal.example,*.pythonhosted.org,10.0.0.0/8",
		"NODE_USE_ENV_PROXY":  "1",
		"NODE_EXTRA_CA_CERTS": "/t/ca.pem",
		"npm_config_cafile":   "/t/roots-2.pem",
		"PIP_CERT":            "/t/roots-1.pem",
		"SSL_CERT_FILE":       "/t/roots-0.pem",
		"REQUESTS_CA_BUNDLE":  "/t/roots-1.pem",
		"CURL_CA_BUNDLE":      "/t/roots-0.pem",
		ActiveEnv:             proxyURL,
	} {
		if v := got.Get(key); v != want {
			t.Errorf("%s = %q; want %q", key, v, want)
		}
	}
	// Each variable is assigned once, and npm's in one case only: npm reads
	// NPM_CONFIG_CAFILE too, and would take either.
	seen := map[string]bool{}
	for _, kv := range got {
		key, _, _ := strings.Cut(kv, "=")
		if seen[key] {
			t.Errorf("%s is assigned twice", key)
		}
		seen[key] = true
		if key == "NPM_CONFIG_CAFILE" {
			t.Error("NPM_CONFIG_CAFILE survived next to npm_config_cafile")
		}
	}
	if !slices.Contains([]string(base), "HTTPS_PROXY=http://corp:3128") {
		t.Error("ChildEnv changed its input")
	}

	// Without a NO_PROXY of the user none is invented, but npm's own
	// setting is still replaced. Not with an empty value: npm skips an
	// empty variable and reads noproxy from .npmrc instead.
	noCafile := &Trust{CA: "/t/ca.pem", Files: map[string]string{"SSL_CERT_FILE": "/t/roots-0.pem"}}
	bare := Env(ChildEnv(Env{"PATH=/usr/bin"}, proxyURL, noCafile, hosts, Settings{}))
	if slices.ContainsFunc([]string(bare), func(kv string) bool { return strings.HasPrefix(kv, "NO_PROXY=") || strings.HasPrefix(kv, "no_proxy=") }) {
		t.Errorf("a NO_PROXY appeared: %v", bare)
	}
	if v := bare.Get("npm_config_noproxy"); v != noProxyNothing || noProxyCovers(v, "registry.npmjs.org", "443") {
		t.Errorf("npm_config_noproxy = %q; want an entry that covers no host", v)
	}
	// Without a cafile of the user npm is given none: it keeps the roots of
	// Node, which NODE_EXTRA_CA_CERTS adds the authority to.
	if slices.ContainsFunc([]string(bare), func(kv string) bool { return strings.HasPrefix(strings.ToLower(kv), "npm_config_cafile=") }) {
		t.Errorf("npm was given a cafile the user did not have: %v", bare)
	}

	// The noproxy of .npmrc is npm's list, not the environment's: its
	// entries for other hosts stay, the one for the registry goes.
	npmrc := Settings{Npm: ToolConfig{NoProxy: "registry.npmjs.org,npm.internal.example", NoProxySet: true}}
	withNpmrc := Env(ChildEnv(Env{"NO_PROXY=localhost"}, proxyURL, noCafile, hosts, npmrc))
	if v := withNpmrc.Get("npm_config_noproxy"); v != "npm.internal.example" {
		t.Errorf("npm_config_noproxy = %q; want the entry of .npmrc that is not an intercepted host", v)
	}
	if v := withNpmrc.Get("NO_PROXY"); v != "localhost" {
		t.Errorf("NO_PROXY = %q", v)
	}
}

func TestRewriteNoProxy(t *testing.T) {
	hosts := []Host{{Name: "registry.npmjs.org"}, {Name: "files.pythonhosted.org"}, {Name: "127.0.0.1", Port: "4873"}, {Name: "::1", Port: "8443"}}
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"localhost,example.com", "localhost,example.com"},
		{"registry.npmjs.org", ""},
		{"REGISTRY.NPMJS.ORG", ""},
		{"registry.npmjs.org:443", ""},
		{"npmjs.org", ""},   // a domain covers its subdomains
		{".npmjs.org", ""},  // so does the dotted form
		{"*.npmjs.org", ""}, // and the wildcard one
		{"org", ""},
		{"*", ""},
		{"notnpmjs.org,mjs.org", "notnpmjs.org,mjs.org"}, // a suffix that is not a domain boundary
		{"localhost, 127.0.0.1 ,::1", "localhost"},
		{"127.0.0.0/8,10.0.0.0/8", "10.0.0.0/8"},
		{"127.0.0.1:4873", ""},
		{"127.0.0.1:443,[::1]:443,[::1]:8443", "127.0.0.1:443,[::1]:443"},
		{"a.example,,files.pythonhosted.org,b.example", "a.example,b.example"},
	} {
		if got := RewriteNoProxy(tc.in, hosts); got != tc.want {
			t.Errorf("RewriteNoProxy(%q) = %q; want %q", tc.in, got, tc.want)
		}
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The variables reach every descendant of the command. What each one named
// before is what it names after, with the authority added: a bundle of the
// user is not swapped for the system roots, nor merged with them.
func TestWriteTrustKeepsWhatTheUserTrusted(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"system.pem":   pemOf("SYSTEM"),
		"corp.pem":     pemOf("CORP"),
		"requests.pem": pemOf("REQUESTS"),
		"npm.pem":      pemOf("NPM"),
		"pipconf.pem":  pemOf("PIPCONF"),
		"extra.pem":    pemOf("EXTRA"),
	})
	t.Setenv("TMPDIR", dir)
	withSystemRoots(t, filepath.Join(dir, "system.pem"))
	authority := pemOf("AUTHORITY")
	in := func(name string) string { return filepath.Join(dir, name) }

	for _, tc := range []struct {
		name string
		env  Env
		user Settings
		want map[string]string // variable to the labels its file holds
		ca   string
	}{
		{
			name: "nothing set: the system roots everywhere, and no cafile for npm",
			env:  Env{},
			want: map[string]string{"SSL_CERT_FILE": "SYSTEM", "CURL_CA_BUNDLE": "SYSTEM", "REQUESTS_CA_BUNDLE": "SYSTEM", "PIP_CERT": "SYSTEM"},
			ca:   "AUTHORITY",
		},
		{
			name: "a bundle of the user in SSL_CERT_FILE replaces the system roots, as it did",
			env:  Env{"SSL_CERT_FILE=" + in("corp.pem")},
			// curl reads SSL_CERT_FILE when it has no bundle of its own;
			// requests and pip do not.
			want: map[string]string{"SSL_CERT_FILE": "CORP", "CURL_CA_BUNDLE": "CORP", "REQUESTS_CA_BUNDLE": "SYSTEM", "PIP_CERT": "SYSTEM"},
			ca:   "AUTHORITY",
		},
		{
			name: "REQUESTS_CA_BUNDLE is what requests and pip trust, and nothing else does",
			env:  Env{"REQUESTS_CA_BUNDLE=" + in("requests.pem")},
			want: map[string]string{"SSL_CERT_FILE": "SYSTEM", "CURL_CA_BUNDLE": "SYSTEM", "REQUESTS_CA_BUNDLE": "REQUESTS", "PIP_CERT": "REQUESTS"},
			ca:   "AUTHORITY",
		},
		{
			name: "every variable its own file",
			env: Env{
				"SSL_CERT_FILE=" + in("corp.pem"), "REQUESTS_CA_BUNDLE=" + in("requests.pem"),
				"PIP_CERT=" + in("pipconf.pem"), "NODE_EXTRA_CA_CERTS=" + in("extra.pem"),
			},
			user: Settings{Npm: ToolConfig{CAFile: in("npm.pem")}},
			want: map[string]string{
				"SSL_CERT_FILE": "CORP", "CURL_CA_BUNDLE": "CORP", "REQUESTS_CA_BUNDLE": "REQUESTS",
				"PIP_CERT": "PIPCONF", "npm_config_cafile": "NPM",
			},
			ca: "EXTRA AUTHORITY",
		},
		{
			name: "cert in pip.conf and cafile in .npmrc",
			env:  Env{},
			user: Settings{Npm: ToolConfig{CAFile: in("npm.pem")}, Pip: ToolConfig{CAFile: in("pipconf.pem")}},
			want: map[string]string{
				"SSL_CERT_FILE": "SYSTEM", "CURL_CA_BUNDLE": "SYSTEM", "REQUESTS_CA_BUNDLE": "SYSTEM",
				"PIP_CERT": "PIPCONF", "npm_config_cafile": "NPM",
			},
			ca: "AUTHORITY",
		},
		{
			name: "a variable naming a missing file is as good as unset",
			env:  Env{"SSL_CERT_FILE=" + in("missing.pem"), "CURL_CA_BUNDLE=" + in("missing.pem")},
			user: Settings{Npm: ToolConfig{CAFile: in("missing.pem")}},
			want: map[string]string{"SSL_CERT_FILE": "SYSTEM", "CURL_CA_BUNDLE": "SYSTEM", "REQUESTS_CA_BUNDLE": "SYSTEM", "PIP_CERT": "SYSTEM"},
			ca:   "AUTHORITY",
		},
	} {
		trust, err := WriteTrust(tc.env, tc.user, "", []byte(authority))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(trust.Files) != len(tc.want) {
			t.Errorf("%s: files for %v; want %d variables", tc.name, trust.Files, len(tc.want))
		}
		for variable, label := range tc.want {
			if got, want := readFile(t, trust.Files[variable]), pemOf(label)+authority; got != want {
				t.Errorf("%s: %s holds\n%s\nwant\n%s", tc.name, variable, got, want)
			}
		}
		wantCA := ""
		for _, label := range strings.Fields(tc.ca) {
			wantCA += pemOf(label)
		}
		if got := readFile(t, trust.CA); got != wantCA {
			t.Errorf("%s: the file for NODE_EXTRA_CA_CERTS holds\n%s\nwant\n%s", tc.name, got, wantCA)
		}
		if runtime.GOOS != "windows" {
			if info, err := os.Stat(trust.Dir); err != nil || info.Mode().Perm() != 0o700 {
				t.Errorf("%s: directory mode %v, %v; want 0700", tc.name, info.Mode().Perm(), err)
			}
		}
		if err := trust.Remove(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(trust.Dir); !os.IsNotExist(err) {
			t.Errorf("%s: the directory is still there: %v", tc.name, err)
		}
	}

	// No roots to start from is an error, not a bundle of the authority
	// alone: every tunnelled host would fail its certificate check.
	withSystemRoots(t, in("missing.pem"))
	if _, err := WriteTrust(Env{}, Settings{}, "", []byte(authority)); err == nil {
		t.Error("a bundle was written without roots")
	}
	left, _ := filepath.Glob(filepath.Join(dir, "fastvuln-proxy-*"))
	if len(left) != 0 {
		t.Errorf("directories left behind: %v", left)
	}
}

type upstreamCase struct{ scheme, host, want string }

func TestUpstreamProxy(t *testing.T) {
	env := Env{"https_proxy=corp.example:3128", "HTTP_PROXY=http://user:pw@plain.example:8080", "NO_PROXY=.internal.example,10.0.0.0/8"}
	via, err := UpstreamProxy(env, ToolConfig{})
	if err != nil {
		t.Fatal(err)
	}
	check := func(via func(scheme, host string) *url.URL, cases []upstreamCase) {
		t.Helper()
		for _, tc := range cases {
			got := ""
			if u := via(tc.scheme, tc.host); u != nil {
				got = u.String()
			}
			if got != tc.want {
				t.Errorf("%s://%s goes through %q; want %q", tc.scheme, tc.host, got, tc.want)
			}
		}
	}
	check(via, []upstreamCase{
		{"https", "registry.npmjs.org", "http://corp.example:3128"},
		{"http", "registry.npmjs.org", "http://user:pw@plain.example:8080"},
		// A host of the user's NO_PROXY is reached directly by the proxy
		// too, intercepted or not.
		{"https", "npm.internal.example", ""},
		{"https", "10.2.3.4", ""},
	})

	// The proxy of the tool wins over the environment's, for both schemes,
	// and so does its list of hosts reached directly.
	tool := ToolConfig{Proxy: "http://npm-proxy.example:8080", NoProxy: "registry.npmjs.org", NoProxySet: true}
	via, err = UpstreamProxy(env, tool)
	if err != nil {
		t.Fatal(err)
	}
	check(via, []upstreamCase{
		{"https", "pypi.org", "http://npm-proxy.example:8080"},
		{"http", "pypi.org", "http://npm-proxy.example:8080"},
		{"https", "registry.npmjs.org", ""},
		{"https", "npm.internal.example", "http://npm-proxy.example:8080"},
	})

	none, err := UpstreamProxy(Env{"PATH=/usr/bin"}, ToolConfig{})
	if err != nil || none("https", "registry.npmjs.org") != nil {
		t.Errorf("no proxy configured: %v, %v", none("https", "registry.npmjs.org"), err)
	}
	if _, err := UpstreamProxy(Env{"HTTPS_PROXY=socks5://corp.example:1080"}, ToolConfig{}); err == nil {
		t.Error("a SOCKS proxy was accepted: the requests would leave without it")
	}
	// A proxy URL that cannot be read is not printed: it may hold a password.
	_, err = UpstreamProxy(Env{"HTTPS_PROXY=http://user:hunter2@[bad"}, ToolConfig{})
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error %v; want one without the value", err)
	}
}

func TestPipExplicitUpstreamIgnoresNoProxy(t *testing.T) {
	const explicit = "http://explicit-proxy.example:8080"
	env := Env{"HTTP_PROXY=http://env-proxy.example:8080", "HTTPS_PROXY=http://env-proxy.example:8080", "NO_PROXY=registry.example"}
	withExplicit := Settings{Pip: ToolConfig{Proxy: explicit}}
	via, err := UpstreamProxy(env, withExplicit.For("pip"))
	if err != nil {
		t.Fatal(err)
	}
	for _, scheme := range []string{"http", "https"} {
		if proxy := via(scheme, "registry.example"); proxy == nil || proxy.String() != explicit {
			t.Errorf("explicit pip upstream for %s: got %v, want %s", scheme, proxy, explicit)
		}
	}

	via, err = UpstreamProxy(env, (Settings{}).For("pip"))
	if err != nil {
		t.Fatal(err)
	}
	if proxy := via("https", "registry.example"); proxy != nil {
		t.Errorf("environment-only pip upstream: got %v, want NO_PROXY bypass", proxy)
	}
}

func TestUpstreamNoProxyKeepsPortScope(t *testing.T) {
	const proxy = "http://proxy.example:3128"
	via, err := UpstreamProxy(Env{"HTTPS_PROXY=" + proxy, "HTTP_PROXY=" + proxy,
		"NO_PROXY=mirror.example:443,[::1]:8443,.packages.example:80"}, ToolConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []upstreamCase{
		{"https", "mirror.example", ""},
		{"https", "mirror.example:443", ""},
		{"https", "mirror.example:8443", proxy},
		{"http", "mirror.example", proxy},
		{"https", "[::1]:8443", ""},
		{"https", "[::1]:443", proxy},
		{"https", "[::1]", proxy},
		{"http", "files.packages.example", ""},
		{"https", "files.packages.example", proxy},
	} {
		got := ""
		if u := via(tc.scheme, tc.host); u != nil {
			got = u.String()
		}
		if got != tc.want {
			t.Errorf("%s://%s uses %q; want %q", tc.scheme, tc.host, got, tc.want)
		}
	}
}

func TestChildKeepsDistinctNoProxyLists(t *testing.T) {
	env := Env{"NO_PROXY=upper.example,pypi.org", "no_proxy=lower.example,pypi.org"}
	got := Env(ChildEnv(env, "http://127.0.0.1:1", &Trust{}, DefaultHosts(), Settings{}))
	if got.Get("NO_PROXY") != "upper.example" || got.Get("no_proxy") != "lower.example" {
		t.Fatalf("NO_PROXY=%q, no_proxy=%q", got.Get("NO_PROXY"), got.Get("no_proxy"))
	}
	env = Env{"NO_PROXY=upper.example", "no_proxy=pypi.org"}
	got = Env(ChildEnv(env, "http://127.0.0.1:1", &Trust{}, DefaultHosts(), Settings{}))
	if got.Get("no_proxy") != noProxyNothing {
		t.Fatalf("an emptied lowercase list lets pip fall back to %q", got.Get("NO_PROXY"))
	}
}

func TestUpstreamNoProxyFollowsToolPrecedence(t *testing.T) {
	for _, tc := range []struct {
		tool, upper, lower, direct string
	}{
		{"pip", "upper.example", "lower.example", "lower.example"},
		{"pip", "upper.example", "", "upper.example"},
		{"uv", "upper.example", "lower.example", "upper.example"},
		{"uvx", "", "lower.example", ""},
		{"npm", "upper.example", "lower.example", "lower.example"},
		{"npx", "upper.example", "lower.example", "lower.example"},
	} {
		t.Run(tc.tool+"/"+tc.upper+"/"+tc.lower, func(t *testing.T) {
			env := Env{"HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=" + tc.upper, "no_proxy=" + tc.lower}
			via, err := UpstreamProxy(env, (Settings{}).For(tc.tool))
			if err != nil {
				t.Fatal(err)
			}
			for _, host := range []string{"upper.example", "lower.example"} {
				if direct := via("https", host) == nil; direct != (host == tc.direct) {
					t.Errorf("%s bypass = %v, want %v", host, direct, host == tc.direct)
				}
			}
		})
	}
}

func TestUpstreamNoProxyUsesToolHostMatching(t *testing.T) {
	const proxy = "http://127.0.0.1:1"
	for _, tc := range []struct {
		tool, entry, authority string
		direct                 bool
	}{
		{"npm", "mirror.example:443", "mirror.example:443", false},
		{"npx", ".mirror.example", "pkg.mirror.example:443", true},
		{"npm", "*.mirror.example", "pkg.mirror.example:443", false},
		{"npm", "*", "mirror.example:443", false},
		{"npm", "192.0.2.0/24", "192.0.2.10:443", false},
		{"uv", "mirror.example:443", "mirror.example:443", false},
		{"uvx", ".mirror.example", "pkg.mirror.example:443", true},
		{"uv", "*.mirror.example", "pkg.mirror.example:443", false},
		{"pip", "mirror.example:443", "mirror.example:443", true},
		{"pip", "mirror.example:443", "mirror.example", false},
		{"pip", "127.0.0.1:8080", "127.0.0.1:8080", false},
	} {
		t.Run(tc.tool+"/"+tc.entry+"/"+tc.authority, func(t *testing.T) {
			env := Env{"HTTPS_PROXY=" + proxy, "NO_PROXY=" + tc.entry}
			via, err := UpstreamProxy(env, (Settings{}).For(tc.tool))
			if err != nil {
				t.Fatal(err)
			}
			if direct := via("https", tc.authority) == nil; direct != tc.direct {
				t.Errorf("bypass = %v, want %v", direct, tc.direct)
			}
		})
	}
}

func TestBundledToolsRefuseUnknownDefaultRoots(t *testing.T) {
	ca, err := NewAuthority([]string{"registry.test"})
	if err != nil {
		t.Fatal(err)
	}
	dir := writeFiles(t, map[string]string{"system.pem": string(ca.CertPEM())})
	withSystemRoots(t, filepath.Join(dir, "system.pem"))
	for _, tool := range []string{"npm", "npx", "pnpm", "yarn", "bun", "poetry"} {
		t.Run(tool, func(t *testing.T) {
			if _, err := RootPool(nil, Settings{}, tool); err == nil {
				t.Fatalf("%s silently accepted the system root instead of its own roots", tool)
			}
		})
	}
	trust, err := WriteTrust(nil, Settings{}, "poetry", ca.CertPEM())
	if err == nil {
		_ = trust.Remove()
		t.Fatal("Poetry child silently accepted a substitute for Requests' roots")
	}
}
