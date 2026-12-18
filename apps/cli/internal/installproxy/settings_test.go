package installproxy

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNpmConfig(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"home/.npmrc": "; the user's file\n" +
			"proxy = http://user-proxy.example:8080\n" +
			"noproxy=registry.npmjs.org\n" +
			"cafile=~/corp.pem\n" +
			"//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
		"global/etc/npmrc":               "https-proxy=http://global-proxy.example:3128\ncafile=/etc/global.pem\n",
		"project/package.json":           "{}",
		"project/.npmrc":                 "# the project's file\nhttps-proxy = \"http://project-proxy.example:${PORT}\"\n",
		"project/packages/a/src/keep.js": "",
		"elsewhere/.npmrc":               "proxy=http://cwd-proxy.example\n",
		"other.npmrc":                    "proxy=null\nhttps-proxy=false\n",
	})
	in := func(name string) string { return filepath.Join(dir, name) }
	home := "HOME=" + in("home")
	for _, tc := range []struct {
		name string
		env  Env
		cwd  string
		want ToolConfig
	}{
		{
			name: "the user's file",
			env:  Env{home},
			cwd:  in("home"),
			want: ToolConfig{Proxy: "http://user-proxy.example:8080", NoProxy: "registry.npmjs.org", NoProxySet: true, CAFile: in("home/corp.pem")},
		},
		{
			name: "the project's file wins over the user's, and is found from a directory below it",
			env:  Env{home, "PORT=9000"},
			cwd:  in("project/packages/a/src"),
			// https-proxy is what npm uses when both are set.
			want: ToolConfig{Proxy: "http://project-proxy.example:9000", NoProxy: "registry.npmjs.org", NoProxySet: true, CAFile: in("home/corp.pem")},
		},
		{
			name: "the global file is under the prefix, below the others",
			env:  Env{"HOME=" + in("nobody"), "npm_config_prefix=" + in("global")},
			cwd:  in("nobody"),
			want: ToolConfig{Proxy: "http://global-proxy.example:3128", CAFile: "/etc/global.pem"},
		},
		{
			name: "without a package.json above, the file of the directory itself",
			env:  Env{"HOME=" + in("nobody")},
			cwd:  in("elsewhere"),
			want: ToolConfig{Proxy: "http://cwd-proxy.example"},
		},
		{
			name: "npm_config_ variables win over every file, in any case",
			env:  Env{home, "NPM_CONFIG_HTTPS_PROXY=http://env-proxy.example", "npm_config_noproxy=localhost", "npm_config_cafile=relative.pem"},
			cwd:  in("project"),
			want: ToolConfig{Proxy: "http://env-proxy.example", NoProxy: "localhost", NoProxySet: true, CAFile: in("project/relative.pem")},
		},
		{
			name: "an empty variable is skipped, as npm skips it",
			env:  Env{home, "npm_config_noproxy=", "npm_config_proxy="},
			cwd:  in("home"),
			want: ToolConfig{Proxy: "http://user-proxy.example:8080", NoProxy: "registry.npmjs.org", NoProxySet: true, CAFile: in("home/corp.pem")},
		},
		{
			name: "userconfig names another file; null and false mean no proxy",
			env:  Env{home, "npm_config_userconfig=" + in("other.npmrc")},
			cwd:  in("nobody"),
			want: ToolConfig{},
		},
		{
			name: "nothing configured",
			env:  Env{"HOME=" + in("nobody")},
			cwd:  in("nobody"),
			want: ToolConfig{},
		},
	} {
		_ = os.MkdirAll(tc.cwd, 0o755)
		if above := npmProjectDir(tc.cwd); tc.cwd == in("elsewhere") && above != tc.cwd {
			// The machine has a package.json above its temporary directory,
			// and npm would read the .npmrc next to that one instead.
			t.Logf("%s: skipped, %s is a project", tc.name, above)
			continue
		}
		// PATH is empty: no node to find a global file next to.
		if got := npmConfig(tc.env, tc.cwd, false); got != tc.want {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, got, tc.want)
		}
	}
}

func TestPipConfig(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"home/.config/pip/pip.conf": "[global]\nproxy = http://user-proxy.example:8080\ncert = ~/corp.pem\n\n[install]\nproxy = http://install-only.example\n",
		"home/.pip/pip.conf":        "[global]\nproxy: http://legacy-proxy.example\ntimeout = 60\n",
		"venv/pip.conf":             "[global]\ncert = /venv/roots.pem\n",
		"named.conf":                "[Global]\nPROXY = 'http://named-proxy.example'\n",
		"xdg/pip/pip.conf":          "[global]\nproxy = http://xdg-proxy.example\n",
	})
	in := func(name string) string { return filepath.Join(dir, name) }
	home := "HOME=" + in("home")
	for _, tc := range []struct {
		name string
		env  Env
		want ToolConfig
	}{
		{"the user's file wins over the legacy one", Env{home}, ToolConfig{Proxy: "http://user-proxy.example:8080", CAFile: in("home/corp.pem")}},
		{"XDG_CONFIG_HOME moves the user's file", Env{home, "XDG_CONFIG_HOME=" + in("xdg")}, ToolConfig{Proxy: "http://xdg-proxy.example"}},
		{"the virtual environment wins over the user", Env{home, "VIRTUAL_ENV=" + in("venv")}, ToolConfig{Proxy: "http://user-proxy.example:8080", CAFile: "/venv/roots.pem"}},
		{"an existing PIP_CONFIG_FILE suppresses user files", Env{home, "PIP_CONFIG_FILE=" + in("named.conf")}, ToolConfig{Proxy: "http://named-proxy.example"}},
		{"a missing PIP_CONFIG_FILE does not suppress user files", Env{home, "PIP_CONFIG_FILE=" + in("missing.conf")}, ToolConfig{Proxy: "http://user-proxy.example:8080", CAFile: in("home/corp.pem")}},
		{"PIP_CONFIG_FILE of the null device: no file is read", Env{home, "PIP_CONFIG_FILE=" + os.DevNull}, ToolConfig{}},
		{"PIP_PROXY and PIP_CERT win over every file", Env{home, "PIP_PROXY=http://env-proxy.example", "PIP_CERT=/env/roots.pem"}, ToolConfig{Proxy: "http://env-proxy.example", CAFile: "/env/roots.pem"}},
		{"nothing configured", Env{"HOME=" + in("nobody")}, ToolConfig{}},
	} {
		got := pipConfig(tc.env)
		// A pip.conf of the machine the test runs on is not this test's.
		if _, err := os.Stat("/etc/pip.conf"); err == nil {
			t.Skip("this machine has an /etc/pip.conf")
		}
		if _, err := os.Stat("/etc/xdg/pip/pip.conf"); err == nil {
			t.Skip("this machine has an /etc/xdg/pip/pip.conf")
		}
		if got != tc.want {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, got, tc.want)
		}
	}
}

func TestSettingsFor(t *testing.T) {
	s := Settings{Npm: ToolConfig{Proxy: "npm"}, Pip: ToolConfig{Proxy: "pip"}}
	for tool, want := range map[string]string{"npm": "npm", "npx": "npm", "pip": "pip", "uv": "", "uvx": ""} {
		if got := s.For(tool).Proxy; got != want {
			t.Errorf("For(%q) = %q; want %q", tool, got, want)
		}
	}
}

func TestReadINI(t *testing.T) {
	dir := writeFiles(t, map[string]string{"f.ini": "top = 1\n; comment\n# comment\n\n[One]\nKey = 'quoted value'\nurl = http://host:8080/a=b\nbroken line\n[two]\nkey = other\n"})
	path := filepath.Join(dir, "f.ini")
	if got := readINI(path, "", "="); len(got) != 1 || got["top"] != "1" {
		t.Errorf("before any section: %v", got)
	}
	if got := readINI(path, "one", "=:"); len(got) != 2 || got["key"] != "quoted value" || got["url"] != "http://host:8080/a=b" {
		t.Errorf("section one: %v", got)
	}
	if got := readINI(filepath.Join(dir, "missing"), "", "="); len(got) != 0 {
		t.Errorf("a missing file: %v", got)
	}
	if got := expandEnv("a${X}b${MISSING}c${X", Env{"X=${X}"}); got != "a${X}bc${X" {
		t.Errorf("expandEnv = %q", got)
	}
}

func TestReadNpmSettingsDoesNotTreatOmittedProxyAsUnset(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in for npm")
	}
	dir := t.TempDir()
	npm := filepath.Join(dir, "npm")
	const secret = "synthetic-password"
	for _, field := range []string{`"proxy":null`, `"https-proxy":null`} {
		script := "#!/bin/sh\nprintf '%s\\n' '{\"cafile\":null,\"ca\":null,\"strict-ssl\":true," + field + "}'\nprintf '%s\\n' '" + secret + "' >&2\n"
		if err := os.WriteFile(npm, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := ReadNpmSettings(context.Background(), Env{}, dir, npm, false)
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatal("an omitted npm proxy setting must fail closed without exposing credentials")
		}
	}
}

// npm prints a UUID-shaped path segment as ***, even in npm prefix.
func TestReadNpmPathsUndoRedaction(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in for npm")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(base, "eaeaf492-4bfb-450c-8d2f-3a310c1e21b1", "proj")
	for _, dir := range []string{project, filepath.Join(base, "not-a-uuid")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	redacted := filepath.Join(base, "***", "proj")
	npm := filepath.Join(t.TempDir(), "npm")
	script := "#!/bin/sh\nif [ \"$1\" = prefix ]; then printf '%s\\n' '" + redacted + "'; exit; fi\n" +
		"printf '%s\\n' 'global = false' 'location = \"user\"' 'package-lock = true' 'save = true' " +
		"'cache = \"" + redacted + "/cache\"' 'userconfig = \"" + redacted + "/.npmrc\"' " +
		"'; \"project\" config from " + redacted + "/.npmrc'\n"
	if err := os.WriteFile(npm, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := ReadNpmProjectRoot(context.Background(), Env{}, project, npm, nil)
	if err != nil || root != project {
		t.Fatalf("root %q, %v: want %q", root, err, project)
	}
	s, err := ReadNpmInstallSettings(context.Background(), Env{}, project, npm, nil)
	rc := filepath.Join(project, ".npmrc")
	if err != nil || s.ProjectConfig != rc || s.UserConfig != rc || s.Cache != filepath.Join(project, "cache") {
		t.Fatalf("settings %+v, %v", s, err)
	}
	// Two candidates: npm's answer cannot be told apart, so fail closed.
	if err := os.MkdirAll(filepath.Join(base, "0b8d2f7c-1c2a-4e7f-9d3b-5a6c7e8f9a0b", "proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	if root, err := ReadNpmProjectRoot(context.Background(), Env{}, project, npm, nil); err == nil {
		t.Fatalf("ambiguous redacted root resolved to %q", root)
	}
	if _, err := ReadNpmInstallSettings(context.Background(), Env{}, project, npm, nil); err == nil {
		t.Fatal("ambiguous redacted project config accepted")
	}
}

// A sibling UUID directory that does not hold the rest of the path must not
// make a redacted path ambiguous; a config path still unrecoverable is
// reported as hidden instead of refusing every npm command.
func TestReadNpmPathsSkipUnrelatedUUIDSiblings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in for npm")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(base, "eaeaf492-4bfb-450c-8d2f-3a310c1e21b1", "proj")
	for _, dir := range []string{project, filepath.Join(base, "0b8d2f7c-1c2a-4e7f-9d3b-5a6c7e8f9a0b", "other")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(project, ".npmrc"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	redacted := filepath.Join(base, "***", "proj")
	npm := filepath.Join(t.TempDir(), "npm")
	script := "#!/bin/sh\nif [ \"$1\" = prefix ]; then printf '%s\\n' '" + redacted + "'; exit; fi\n" +
		"printf '%s\\n' 'global = false' 'location = \"user\"' 'package-lock = true' 'save = true' " +
		"'userconfig = \"" + filepath.Join(base, "***", "missing", ".npmrc") + "\"' " +
		"'; \"project\" config from " + redacted + "/.npmrc'\n"
	if err := os.WriteFile(npm, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := ReadNpmProjectRoot(context.Background(), Env{}, project, npm, nil)
	if err != nil || root != project {
		t.Fatalf("root %q, %v: want %q", root, err, project)
	}
	s, err := ReadNpmInstallSettings(context.Background(), Env{}, project, npm, nil)
	if err != nil || s.ProjectConfig != filepath.Join(project, ".npmrc") || s.UserConfig != "" || !s.ConfigHidden {
		t.Fatalf("settings %+v, %v", s, err)
	}
}
