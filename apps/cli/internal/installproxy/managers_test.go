package installproxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestPnpmCafileMatchesEffectiveCA(t *testing.T) {
	ca := pemOf("private-root")
	dir := writeFiles(t, map[string]string{"roots.pem": ca})
	for _, tc := range []struct {
		name, effective string
		supported       bool
	}{
		{"loaded from cafile", ca[:len(ca)-1], true},
		{"mismatched inline CA", pemOf("different-root"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := json.Marshal(map[string]any{"cafile": "roots.pem", "ca": []string{tc.effective}})
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := parsePnpmSettings(out, nil, dir)
			if err != nil || (cfg.UnsupportedTrust == "") != tc.supported || cfg.CAFile != filepath.Join(dir, "roots.pem") {
				t.Errorf("config = %+v, err = %v", cfg, err)
			}
		})
	}
}

func TestManagerUpstreamProxy(t *testing.T) {
	env := Env{
		"NO_PROXY=bare.test", "no_proxy=registry.test other.test:0443,10.0.0.0/8",
		"HTTPS_PROXY=http://upper.test:8080", "https_proxy=http://lower.test:8080",
		"ALL_PROXY=http://all.test:8080",
	}
	tests := []struct {
		name, scheme, authority, want string
		config                        ToolConfig
	}{
		{"Bun lowercase and space", "https", "registry.test", "", ToolConfig{noProxyTool: "bun"}},
		{"Bun numeric port", "https", "other.test:443", "", ToolConfig{noProxyTool: "bun"}},
		{"Bun skips other port", "https", "other.test:1443", "lower.test:8080", ToolConfig{noProxyTool: "bun"}},
		{"Bun CIDR", "https", "10.0.1.5:443", "", ToolConfig{noProxyTool: "bun"}},
		{"Bun ALL_PROXY", "http", "other.test", "all.test:8080", ToolConfig{noProxyTool: "bun"}},
		{"Yarn ignores generic env", "https", "other.test", "", ToolConfig{noProxyTool: "yarn"}},
		{"Yarn ignores NO_PROXY", "https", "bare.test", "explicit.test:8080",
			ToolConfig{noProxyTool: "yarn", Proxy: "http://explicit.test:8080"}},
		{"pnpm defaults HTTP to HTTPS", "http", "bare.test", "lower.test:8080", ToolConfig{noProxyTool: "pnpm"}},
		{"pnpm config bypass", "http", "registry.test:123", "", ToolConfig{
			noProxyTool: "pnpm", NoProxy: "registry.test", NoProxySet: true,
		}},
		{"Poetry lowercase proxy", "https", "bare.test", "lower.test:8080", ToolConfig{noProxyTool: "poetry"}},
		{"Poetry CIDR", "http", "10.0.1.5:80", "", ToolConfig{noProxyTool: "poetry"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			get, err := UpstreamProxy(env, tc.config)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if u := get(tc.scheme, tc.authority); u != nil {
				got = u.Host
			}
			if got != tc.want {
				t.Errorf("upstream = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBunChildRewritesSpaceSeparatedNoProxy(t *testing.T) {
	env := Env{"no_proxy=registry.test other.test:443 registry.test:8443"}
	user := Settings{Manager: ToolConfig{noProxyTool: "bun"}}
	trust := &Trust{CA: "ca.pem"}
	got := Env(ChildEnv(env, "http://localhost:1234", trust, []Host{{Name: "registry.test", Port: "443"}}, user))
	if value := got.Get("no_proxy"); value != "other.test:443,registry.test:8443" {
		t.Errorf("no_proxy = %q", value)
	}
}

func TestUnsupportedManagerTLSSettingsStopSetup(t *testing.T) {
	tests := []struct {
		tool string
		file string
		data string
		env  Env
		args []string
	}{
		{"bun", "bunfig.toml", "[install]\ncafile = 'custom.pem'\n", nil, nil},
		{"bun", ".npmrc", "ca[] = some-pem\n", nil, nil},
		{"bun", "user.toml", "cafile = 'custom.pem'\n", Env{"NPM_CONFIG_USERCONFIG=user.toml"}, nil},
		{"bun", "", "", nil, []string{"install", "--config=other.toml"}},
		{"poetry", "poetry.toml", "[certificates.private]\ncert = 'custom.pem'\n", nil, nil},
		{"poetry", "config/auth.toml", "[certificates.private]\nclient-cert = 'cert.pem'\n", nil, nil},
		{"poetry", "", "", Env{"POETRY_CERTIFICATES_TEST_CERT=custom.pem"}, nil},
		{"poetry", "", "", nil, []string{"-Pelsewhere", "install"}},
		{"pnpm", "", "", nil, []string{"--config.noproxy=registry.test", "install"}},
	}
	for _, tc := range tests {
		t.Run(tc.tool+"/"+tc.file, func(t *testing.T) {
			files := map[string]string{}
			if tc.file != "" {
				files[tc.file] = tc.data
			}
			dir := writeFiles(t, files)
			env := append(tc.env, "POETRY_CONFIG_DIR="+filepath.Join(dir, "config"))
			if _, err := ReadManagerSettings(t.Context(), env, dir, "", tc.tool, tc.args); err == nil {
				t.Fatal("accepted an unsupported setting")
			}
		})
	}
}

func TestPnpmProbeDisablesProjectStartup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in")
	}
	dir := writeFiles(t, map[string]string{
		"pnpm": `#!/bin/sh
printf '%s\n' "$COREPACK_ENABLE_NETWORK" "$@" >probe
printf '%s\n' '{"offline":true,"ignore-pnpmfile":true,"manage-package-manager-versions":false,"config-dependencies":""}'
`,
	})
	bin := filepath.Join(dir, "pnpm")
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadManagerSettings(t.Context(), nil, dir, bin, "pnpm", []string{"install"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "probe"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	if lines[0] != "0" {
		t.Error("Corepack networking was not disabled")
	}
	for _, arg := range []string{"--config.offline=true", "--config.ignore-pnpmfile=true", "--config.manage-package-manager-versions=false", "--config.config-dependencies="} {
		if !slices.Contains(lines, arg) {
			t.Errorf("probe is missing %s", arg)
		}
	}
	probe := filepath.Join(dir, "probe")
	if err := os.Remove(probe); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadManagerSettings(t.Context(), nil, dir, bin, "pnpm", []string{"--ignore-workspace", "install"}); err == nil {
		t.Fatal("accepted --ignore-workspace without applying it to the probe")
	}
	if _, err := os.Stat(probe); !os.IsNotExist(err) {
		t.Fatalf("the rejected option still started pnpm: %v", err)
	}
}

func TestBunRefusesDotenvNetworkSettings(t *testing.T) {
	dir := writeFiles(t, map[string]string{".env.local": "https_proxy=http://local.test:1234\n"})
	for _, args := range [][]string{{"install"}, {"run", "script", "--no-env-file"}} {
		if _, err := ReadManagerSettings(t.Context(), nil, dir, "", "bun", args); err == nil {
			t.Fatalf("accepted Bun dotenv network settings with %v", args)
		}
	}
	if _, err := ReadManagerSettings(t.Context(), nil, dir, "", "bun", []string{"--no-env-file", "install"}); err != nil {
		t.Fatal(err)
	}
}

func TestYarnLeavesSubprocessProxyAlone(t *testing.T) {
	env := Env{
		"HTTP_PROXY=http://upper.test:1", "http_proxy=http://lower.test:2",
		"HTTPS_PROXY=http://upper.test:3", "https_proxy=http://lower.test:4",
		"ALL_PROXY=http://all.test:5", "NO_PROXY=registry.test", "no_proxy=other.test",
		"npm_config_https_proxy=http://npm.test:6", "NODE_USE_ENV_PROXY=0",
		"YARN_HTTP_PROXY=http://yarn.test:7",
	}
	const proxy = "http://127.0.0.1:1234"
	user := Settings{Manager: ToolConfig{noProxyTool: "yarn"}}
	got := Env(ChildEnv(env, proxy, &Trust{CA: "ca.pem"}, []Host{{Name: "registry.test"}}, user))
	for _, entry := range env {
		key, want, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "YARN_") {
			want = proxy
		}
		if got.Get(key) != want {
			t.Errorf("%s = %q, want %q", key, got.Get(key), want)
		}
	}
	if got.Get("YARN_HTTPS_PROXY") != proxy {
		t.Fatal("Yarn HTTPS is not proxied")
	}
}

func TestYarnRejectsExecutableConfigBeforeProbe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in")
	}
	for _, tc := range []struct{ name, file, contents, rc string }{
		{"ancestor yarnPath", ".yarnrc.yml", `"yarnPath": "./local-yarn.cjs"`, ""},
		{"home plugin", "home/.yarnrc.yml", "{plugins: [{path: ./plugin.cjs}]}\n", ""},
		{"custom rc", ".team-yarn.yml", "plugins:\n  - path: ./local.cjs\n", ".team-yarn.yml"},
		{"merged key", ".yarnrc.yml", "common: &common\n  yarnPath: ./local-yarn.cjs\n<<: *common\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeFiles(t, map[string]string{
				tc.file: tc.contents,
				"yarn": `#!/bin/sh
printf 'ran' > probe-ran
printf '%s\n' '{"key":"enableStrictSsl","effective":true}' '{"key":"networkSettings","effective":null}'
`,
			})
			home, cwd, bin := filepath.Join(dir, "home"), filepath.Join(dir, "project"), filepath.Join(dir, "yarn")
			for _, path := range []string{home, cwd} {
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			env := Env{"HOME=" + home}
			if tc.rc != "" {
				env = append(env, "Yarn_Rc_Filename="+tc.rc)
			}
			if _, err := ReadManagerSettings(t.Context(), env, cwd, bin, "yarn", []string{"add", "fixture"}); err == nil {
				t.Error("accepted executable Yarn configuration")
			}
			if _, err := os.Stat(filepath.Join(cwd, "probe-ran")); !os.IsNotExist(err) {
				t.Fatalf("started the Yarn probe before refusing: %v", err)
			}
		})
	}
}

func TestYarnRejectsProjectSelectingLauncherBeforeProbe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in")
	}
	for _, name := range []string{"corepack", "unknown-launcher"} {
		t.Run(name, func(t *testing.T) {
			dir := writeFiles(t, map[string]string{
				"cached-custom": "#!/bin/sh\nprintf ran > launcher-ran\n" +
					"printf '%s\\n' '{\"key\":\"enableStrictSsl\",\"effective\":true}' '{\"key\":\"networkSettings\",\"effective\":null}'\n",
				"bin/" + name:  "#!/bin/sh\nexec ./cached-custom \"$@\"\n",
				"package.json": `{"packageManager":"yarn@https://example.invalid/yarn.js"}`,
			})
			for _, file := range []string{"cached-custom", "bin/" + name} {
				if err := os.Chmod(filepath.Join(dir, file), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			bin := filepath.Join(dir, "bin", "yarn")
			if err := os.Symlink(name, bin); err != nil {
				t.Fatal(err)
			}
			env := Env{"HOME=" + dir, "COREPACK_ENABLE_UNSAFE_CUSTOM_URLS=1", "COREPACK_ENABLE_NETWORK=0"}
			if _, err := ReadManagerSettings(t.Context(), env, dir, bin, "yarn", []string{"install"}); err == nil {
				t.Error("accepted a project-selecting Yarn launcher")
			}
			if _, err := os.Stat(filepath.Join(dir, "launcher-ran")); !os.IsNotExist(err) {
				t.Fatalf("ran the launcher before refusal: %v", err)
			}
		})
	}
}

func TestStandaloneYarnInDotfilesHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Yarn shims are not supported on Windows")
	}
	const bundle = "#!/usr/bin/env node\n/* eslint-disable */\n//prettier-ignore\n(()=>{})();\n"
	const manifest = `{"name":"@yarnpkg/cli-dist","version":"4.12.0","bin":{"yarn":"bin/yarn.js"}}`
	const installed = "home/.local/lib/node_modules/@yarnpkg/cli-dist/bin/yarn.js"
	const projectLocal = "home/src/app/tools/cli-dist/bin/yarn.js"
	dir := writeFiles(t, map[string]string{
		"home/.git/HEAD":                                              "ref: refs/heads/dotfiles\n",
		"home/src/app/.git/HEAD":                                      "ref: refs/heads/main\n",
		"home/src/app/packages/ui/package.json":                       "{}",
		"home/src/app/nested/.git/HEAD":                               "ref: refs/heads/nested\n",
		"home/src/app/nested/packages/ui/package.json":                "{}",
		"home/src/app/vendor/lib/.git":                                "gitdir: ../../.git/modules/lib\n",
		"home/src/app/.git/modules/lib/HEAD":                          "ref: refs/heads/submodule\n",
		"home/src/app/vendor/lib/packages/ui/package.json":            "{}",
		"home/.local/lib/node_modules/@yarnpkg/cli-dist/package.json": manifest,
		"home/src/app/tools/cli-dist/package.json":                    manifest,
		installed:    bundle,
		projectLocal: bundle,
	})
	for _, file := range []string{installed, projectLocal} {
		if err := os.Chmod(filepath.Join(dir, file), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct{ name, cwd string }{
		{"checkout", "home/src/app/packages/ui"},
		{"nested checkout", "home/src/app/nested/packages/ui"},
		{"submodule", "home/src/app/vendor/lib/packages/ui"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := filepath.Join(dir, tc.cwd)
			home := filepath.Join(dir, "home")
			if _, err := standaloneYarn(cwd, filepath.Join(dir, installed), home); err != nil {
				t.Errorf("standalone Yarn outside the project was refused: %v", err)
			}
			if _, err := standaloneYarn(cwd, filepath.Join(dir, projectLocal), home); err == nil {
				t.Error("accepted a launcher inside the enclosing project")
			}
		})
	}

	t.Run("home markers", func(t *testing.T) {
		home := filepath.Join(dir, "home")
		cwd := filepath.Join(home, "src/app/nested/packages/ui")
		for _, tc := range []struct {
			marker  string
			project bool
		}{
			{"package.json", true}, {"yarn.lock", true}, {".yarnrc.yml", false},
		} {
			t.Run(tc.marker, func(t *testing.T) {
				file := filepath.Join(home, tc.marker)
				if err := os.WriteFile(file, []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.Remove(file); err != nil {
						t.Error(err)
					}
				})
				_, err := standaloneYarn(cwd, filepath.Join(dir, installed), home)
				if tc.project && err == nil {
					t.Error("accepted a launcher inside the home Yarn project")
				} else if !tc.project && err != nil {
					t.Errorf("refused standalone Yarn in a home with only a global Yarn RC: %v", err)
				}
			})
		}
	})
}

func TestYarnLauncherProjectMarkers(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"home/.git/HEAD":          "ref: refs/heads/dotfiles\n",
		"home/config/.yarnrc.yml": "{}\n",
		"home/worktree/.git":      "gitdir: ../metadata\n",
		"home/metadata/HEAD":      "ref: refs/heads/main\n",
		"home/invalid/.git":       "not a gitdir\n",
		"home/missing/.git":       "gitdir: ../does-not-exist\n",
		"home/empty/.git/keep":    "",
	})
	home := filepath.Join(dir, "home")
	for _, tc := range []struct {
		dir     string
		project bool
	}{
		{"config", true}, {"worktree", true}, {"invalid", false}, {"missing", false}, {"empty", false},
	} {
		cwd := filepath.Join(home, tc.dir)
		want := ""
		if tc.project {
			want = cwd
		}
		if got := yarnLauncherRoot(cwd, home); got != want {
			t.Errorf("%s: project root = %q, want %q", tc.dir, got, want)
		}
	}
}
