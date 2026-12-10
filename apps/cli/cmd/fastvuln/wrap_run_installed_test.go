package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

func writeRunnerFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestNpmRunnerChecksInstalledRequiredEdges(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("npm .bin symlink fixture")
	}
	for _, variant := range []string{"missing required", "unlocked required", "locked hoisted", "unlocked nested", "missing optional"} {
		t.Run(variant, func(t *testing.T) {
			root := t.TempDir()
			app := filepath.Join(root, "node_modules", "demo")
			key := "dependencies"
			if variant == "missing optional" {
				key = "optionalDependencies"
			}
			writeRunnerFile(t, filepath.Join(app, "package.json"), fmt.Sprintf(`{"name":"demo","version":"1.0.0","bin":{"demo":"cli.js"},"%s":{"dep":"1.0.0"}}`, key))
			writeRunnerFile(t, filepath.Join(app, "cli.js"), "// harmless test fixture")
			bin := filepath.Join(root, "node_modules", ".bin")
			if err := os.MkdirAll(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../demo/cli.js", filepath.Join(bin, "demo")); err != nil {
				t.Fatal(err)
			}
			lock := map[string]npmRunPackage{"node_modules/demo": {Version: "1.0.0"}}
			switch variant {
			case "unlocked required", "locked hoisted", "unlocked nested":
				writeRunnerFile(t, filepath.Join(root, "node_modules", "dep", "package.json"), `{"name":"dep","version":"1.0.0"}`)
			}
			if variant == "locked hoisted" || variant == "unlocked nested" {
				lock["node_modules/dep"] = npmRunPackage{Version: "1.0.0"}
			}
			if variant == "unlocked nested" {
				writeRunnerFile(t, filepath.Join(app, "node_modules", "dep", "package.json"), `{"name":"dep","version":"1.0.0"}`)
			}
			input := npmRunnerArgs{specs: []string{"demo@1.0.0"}}
			tree, err := npmRunnerInstalled(root, input, lock, true)
			if variant == "locked hoisted" || variant == "missing optional" {
				if err != nil {
					t.Fatal(err)
				}
				dep := fastvuln.Query{Ecosystem: "npm", Name: "dep", Version: "1.0.0"}
				if slices.Contains(tree.queries, dep) != (variant == "locked hoisted") {
					t.Fatalf("checked closure = %+v", tree.queries)
				}
			} else if err == nil {
				t.Fatal("unverified required dependency was accepted")
			}
		})
	}
}

func TestNpmRunnerRefusesNonstandardModuleSearchRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("npm .bin symlink fixture")
	}
	for _, nested := range []bool{false, true} {
		t.Run(fmt.Sprintf("nearer module directory %t", nested), func(t *testing.T) {
			root := t.TempDir()
			app := filepath.Join(root, "node_modules", "demo")
			writeRunnerFile(t, filepath.Join(app, "package.json"), `{"name":"demo","version":"1.0.0","bin":{"demo":"lib/cli.js"},"dependencies":{"dep":"1.0.0"}}`)
			writeRunnerFile(t, filepath.Join(app, "lib", "cli.js"), "// harmless launcher fixture")
			writeRunnerFile(t, filepath.Join(root, "node_modules", "dep", "package.json"), `{"name":"dep","version":"1.0.0"}`)
			if nested {
				writeRunnerFile(t, filepath.Join(app, "lib", "node_modules", "dep", "package.json"), `{"name":"dep","version":"2.0.0"}`)
			}
			bin := filepath.Join(root, "node_modules", ".bin")
			if err := os.MkdirAll(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../demo/lib/cli.js", filepath.Join(bin, "demo")); err != nil {
				t.Fatal(err)
			}
			lock := map[string]npmRunPackage{
				"node_modules/demo": {Version: "1.0.0"}, "node_modules/dep": {Version: "1.0.0"},
			}
			tree, err := npmRunnerInstalled(root, npmRunnerArgs{specs: []string{"demo@1.0.0"}}, lock, true)
			if nested {
				if err == nil {
					t.Fatalf("an ambiguous module search root was accepted: %+v", tree.queries)
				}
			} else if err != nil || len(tree.queries) != 2 {
				t.Fatalf("ordinary hoisted dependency was not checked: %+v, %v", tree.queries, err)
			}
		})
	}
}

// npm keys an npx cache lock reached through a symlinked directory (macOS
// /var -> /private/var) by a walk from the given root to its real path.
func TestNpmRunnerLockThroughSymlinkedRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory symlink fixture")
	}
	// Resolve the temp dir first: on macOS it is itself under the /var
	// symlink, which would lengthen the walk this test spells out.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realRoot := filepath.Join(base, "private", "var", "cache", "_npx", "hash")
	if err := os.MkdirAll(realRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("private", "var"), filepath.Join(base, "var")); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "var", "cache", "_npx", "hash")
	registry := &runnerRegistry{origins: map[string]bool{runnerOrigin("https", "registry.example"): true}}
	entry := `{"version":"1.0.0","resolved":"https://registry.example/demo/-/demo-1.0.0.tgz","integrity":"sha512-AAAA"}`
	walk := "../../../../private/var/cache/_npx/hash/"
	for _, tc := range []struct {
		name, keys string
		ok         bool
	}{
		{"walk to the real root", `"` + walk + `node_modules/demo":` + entry, true},
		{"plain keys", `"node_modules/demo":` + entry, true},
		{"walk elsewhere", `"../../../../private/var/cache/_npx/other/node_modules/demo":` + entry, false},
		{"walk outside node_modules", `"` + walk + `demo":` + entry, false},
		{"same package twice", `"node_modules/demo":` + entry + `,"` + walk + `node_modules/demo":` + entry, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeRunnerFile(t, filepath.Join(realRoot, "package-lock.json"),
				`{"lockfileVersion":3,"packages":{"":{},`+tc.keys+`}}`)
			lock, queries, err := readNpmRunnerLock(root, registry)
			if !tc.ok {
				if err == nil {
					t.Fatalf("accepted %v", lock)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, found := lock["node_modules/demo"]; !found || len(lock) != 1 ||
				!slices.Equal(queries, []fastvuln.Query{{Ecosystem: "npm", Name: "demo", Version: "1.0.0"}}) {
				t.Fatalf("lock %v, queries %v", lock, queries)
			}
		})
	}
}

func uvTestInstalledTool(t *testing.T, root, contents string) (dist, bin string) {
	t.Helper()
	dist = filepath.Join(root, "lib", "python3.14", "site-packages", "demo-1.0.0.dist-info")
	bin = filepath.Join(root, "bin", "demo")
	writeRunnerFile(t, filepath.Join(dist, "METADATA"), "Name: demo\nVersion: 1.0.0\n\n")
	writeRunnerFile(t, filepath.Join(dist, "entry_points.txt"), "[console_scripts]\ndemo = demo:main\n")
	writeRunnerFile(t, bin, contents)
	return dist, bin
}

func uvTestLauncherRecord(path, contents string) string {
	digest := sha256.Sum256([]byte(contents))
	return fmt.Sprintf("%s,sha256=%s,%d\n", path, base64.RawURLEncoding.EncodeToString(digest[:]), len(contents))
}

func TestUvRunnerVerifiesLauncherRecord(t *testing.T) {
	const contents = "# fixture launcher\n"
	for _, variant := range []string{"verified", "missing record", "different path", "modified launcher", "duplicate row"} {
		t.Run(variant, func(t *testing.T) {
			root := t.TempDir()
			dist, _ := uvTestInstalledTool(t, root, contents)
			record := uvTestLauncherRecord("../../../bin/demo", contents)
			switch variant {
			case "different path":
				record = uvTestLauncherRecord("../../../bin/other", contents)
			case "modified launcher":
				record = uvTestLauncherRecord("../../../bin/demo", "# another launcher\n")
			case "duplicate row":
				record += record
			}
			if variant != "missing record" {
				writeRunnerFile(t, filepath.Join(dist, "RECORD"), record)
			}
			tree, err := uvRunnerTree(root, uvRunnerArgs{bin: "demo"}, nil)
			if variant == "verified" {
				if err != nil || tree.bin == "" {
					t.Fatalf("verified launcher refused: %+v, %v", tree, err)
				}
			} else if err == nil {
				t.Fatalf("unverified launcher accepted: %+v", tree)
			}
		})
	}
}

func TestUvRunnerDoesNotGuessEphemeralCacheIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uv shell and symlink fixture")
	}
	root := t.TempDir()
	cache := filepath.Join(root, "cache")
	venv := filepath.Join(cache, "environments-v2", "interpreter-key", "other-request")
	dist, _ := uvTestInstalledTool(t, venv, "# fixture launcher\n")
	writeRunnerFile(t, filepath.Join(dist, "RECORD"), uvTestLauncherRecord("../../../bin/demo", "# fixture launcher\n"))
	python := filepath.Join(root, "python")
	writeRunnerFile(t, python, "not executed")
	if err := os.Symlink(python, filepath.Join(venv, "bin", "python")); err != nil {
		t.Fatal(err)
	}
	writeRunnerFile(t, filepath.Join(venv, "pyvenv.cfg"), "include-system-site-packages = false\n")
	uv := filepath.Join(root, "uv")
	writeRunnerFile(t, uv, "#!/bin/sh\ncase \" $* \" in\n *' tool dir '*) printf '%s\\n' \"$TEST_UV_TOOLS\" ;;\n *' cache dir '*) printf '%s\\n' \"$TEST_UV_CACHE\" ;;\n *) exit 2 ;;\nesac\n")
	env := []string{"TEST_UV_CACHE=" + cache, "TEST_UV_TOOLS=" + filepath.Join(root, "tools")}
	tree, err := uvExistingRunner(context.Background(), uv, uvRunnerArgs{bin: "demo", specs: []string{"demo==1.0.0"}}, python, env)
	if err != nil || tree.bin != "" {
		t.Fatalf("want fresh resolution, got %+v, %v", tree, err)
	}
}

func TestUvRunnerIgnoresOnlyNonResolvingSettings(t *testing.T) {
	for _, tc := range []struct {
		file, body string
		overlay    bool
		allowed    bool
	}{
		{"pyproject.toml", "[tool.uv]\nconcurrent-downloads = 2\n", true, true},
		{"uv.toml", "concurrent-installs = 3\nno-progress = true\n", true, true},
		{"user", "color = 'never'\n", false, true},
		{"pyproject.toml", "[tool.uv]\nindex-url = 'http://127.0.0.1:1/simple'\n", true, false},
		{"pyproject.toml", "[tool.uv.sources]\ndemo = { path = '../demo' }\n", true, false},
		{"pyproject.toml", "[tool.uv.sources]\ndemo = { path = '../demo' }\n", false, true},
		{"uv.toml", "find-links = ['../wheels']\n", true, false},
		{"uv.toml", "find-links = ['../wheels']\n", false, true},
		{"user", "override-dependencies = ['demo==1']\n", false, false},
		{"system", "no-index = true\n", false, false},
		{"relative system", "no-index = true\n", false, false},
		{"second system", "no-index = true\n", false, true},
	} {
		t.Run(fmt.Sprintf("%s overlay=%t %s", tc.file, tc.overlay, tc.body), func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("Unix XDG configuration layout")
			}
			root, config, system := t.TempDir(), t.TempDir(), t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", config)
			systemDirs := system
			file := filepath.Join(root, tc.file)
			switch tc.file {
			case "user":
				file = filepath.Join(config, "uv", "uv.toml")
			case "system":
				file = filepath.Join(system, "uv", "uv.toml")
			case "relative system":
				systemDirs = "relative"
				file = filepath.Join(root, systemDirs, "uv", "uv.toml")
			case "second system":
				first := t.TempDir()
				writeRunnerFile(t, filepath.Join(first, "uv", "uv.toml"), "concurrent-downloads = 2\n")
				systemDirs = first + string(os.PathListSeparator) + system
				file = filepath.Join(system, "uv", "uv.toml")
			}
			writeRunnerFile(t, file, tc.body)
			_, err := uvRunnerIndexes(root, uvRunnerArgs{overlay: tc.overlay}, []string{
				"UV_DEFAULT_INDEX=http://127.0.0.1:1/simple", "XDG_CONFIG_HOME=" + config, "XDG_CONFIG_DIRS=" + systemDirs,
			})
			if (err == nil) != tc.allowed {
				t.Fatalf("allowed=%t, got %v", tc.allowed, err)
			}
		})
	}
}
