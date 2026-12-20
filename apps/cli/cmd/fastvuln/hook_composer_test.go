package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRenderComposerPlugin(t *testing.T) {
	php, err := renderHook("hooks/composer/FastvulnPlugin.php", `C:\$HOME\fast"vuln.exe`, phpString)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`BIN = "C:\\\$HOME\\fast\"vuln.exe";`, "'pre-operations-exec'", "'install:composer'"} {
		if !strings.Contains(php, want) {
			t.Errorf("plugin lacks %q", want)
		}
	}
}

// TestComposerHook installs the plugin into a real Composer and drives it
// with a fastvuln that answers what each case says. It needs no network.
// `mise run test-composer` runs it in the official Composer images.
func TestComposerHook(t *testing.T) {
	if _, err := exec.LookPath("composer"); err != nil || runtime.GOOS == "windows" {
		if os.Getenv("FASTVULN_REQUIRE_COMPOSER") != "" {
			t.Fatal("composer is not on PATH")
		}
		t.Skip("composer not installed")
	}
	root := t.TempDir()
	home, stub := filepath.Join(root, "home"), filepath.Join(root, "fast$vuln")
	t.Setenv("COMPOSER_HOME", home)
	t.Setenv("COMPOSER_CACHE_DIR", filepath.Join(root, "cache"))
	t.Setenv("COMPOSER_ALLOW_SUPERUSER", "1")
	t.Setenv("STUB_DIR", root)
	for _, name := range []string{"FASTVULN_BIN", "FASTVULN_HOOK", "FASTVULN_STRICT", "FASTVULN_ALLOW_STALE", "FASTVULN_FATAL_SEVERITY"} {
		t.Setenv(name, "")
	}
	const local = `{"name":"e2e/local","version":"1.0.0"}`
	if err := writeFiles(map[string]string{
		filepath.Join(home, "composer.json"):          `{"repositories":{"packagist.org":false}}`,
		filepath.Join(root, "local", "composer.json"): local,
		stub: "#!/bin/sh\ncat > \"$STUB_DIR/stdin\"\necho \"$@\" > \"$STUB_DIR/args\"\ncat \"$STUB_DIR/report\"\n",
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stub, 0o755); err != nil {
		t.Fatal(err)
	}
	registry := composerRegistry(t, "e2e/lib@1.0.0", "e2e/lib@1.1.0", "e2e/extra@1.0.0")

	var log strings.Builder
	install := func(bin string) {
		t.Helper()
		if code := hookComposer("install", bin, filepath.Join(root, "config"), &log, &log); code != 0 {
			t.Fatalf("hook install: %d\n%s", code, log.String())
		}
	}
	install("/nonexistent/fastvuln")
	project := func(t *testing.T, constraint string) string {
		dir := t.TempDir()
		manifest, _ := json.Marshal(map[string]any{
			"repositories": []any{
				map[string]any{"type": "composer", "url": registry},
				map[string]any{"type": "path", "url": filepath.Join(root, "local")},
				map[string]bool{"packagist.org": false},
			},
			"config":  map[string]bool{"secure-http": false}, // a loopback registry
			"require": map[string]string{"e2e/lib": constraint, "e2e/local": "1.0.0"},
		})
		if err := os.WriteFile(filepath.Join(dir, "composer.json"), manifest, 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	composer := func(dir string, env []string, args ...string) (string, bool) {
		cmd := exec.Command("composer", append(args, "--no-interaction")...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		return string(out), err == nil
	}
	read := func(parts ...string) string {
		b, _ := os.ReadFile(filepath.Join(parts...))
		return string(b)
	}
	const extraClean = `,{"ecosystem":"Packagist","name":"e2e/extra","version":"1.0.0","verdict":"not_vulnerable"}`
	answer := func(database, verdict, extra string, more ...string) {
		report := `{"database":{"status":"` + database + `"},"results":[{"ecosystem":"Packagist","name":"e2e/lib","version":"1.0.0","verdict":"` + verdict + `"` + extra + `}` + strings.Join(more, "") + `]}`
		if err := os.WriteFile(filepath.Join(root, "report"), []byte(report), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if out, ok := composer(project(t, "1.0.0"), nil, "update"); ok || !strings.Contains(out, "/nonexistent/fastvuln") {
		t.Fatalf("a missing fastvuln did not refuse the install:\n%s", out)
	}
	install(stub) // again, with another binary path: the plugin must pick it up

	finding := func(kind, severity string) string {
		return `,"findings":[{"ids":["GHSA-e2e"],"kind":"` + kind + `","severity":"` + severity + `"}]`
	}
	for _, c := range []struct {
		name, database, verdict, extra string
		env                            []string
		installed                      bool
		want                           string
	}{
		{"clean", "fresh", "not_vulnerable", "", nil, true, ""},
		{"high", "fresh", "vulnerable", finding("vulnerability", "high"), nil, false, "high vulnerability in e2e/lib@1.0.0: GHSA-e2e https://osv.dev/vulnerability/GHSA-e2e"},
		{"high, threshold none", "fresh", "vulnerable", finding("vulnerability", "high"), []string{"FASTVULN_FATAL_SEVERITY=none"}, true, "GHSA-e2e"},
		{"low", "fresh", "vulnerable", finding("vulnerability", "low"), nil, true, "low vulnerability in e2e/lib@1.0.0"},
		{"malware, threshold none", "fresh", "vulnerable", finding("malware", "unknown"), []string{"FASTVULN_FATAL_SEVERITY=none"}, false, "malicious package in e2e/lib@1.0.0"},
		{"missing", "missing", "unknown", `,"reason":"no_database"`, nil, false, "no local database"},
		{"no Packagist", "fresh", "unknown", `,"reason":"no_database"`, nil, false, "no Packagist data"},
		{"stale", "stale", "not_vulnerable", "", nil, false, "database is stale"},
		{"stale allowed", "stale", "not_vulnerable", "", []string{"FASTVULN_ALLOW_STALE=1"}, true, "FASTVULN_ALLOW_STALE is set"},
		{"unknown", "fresh", "unknown", `,"reason":"unevaluable_range"`, nil, true, "no answer for e2e/lib@1.0.0"},
		{"unknown, strict", "fresh", "unknown", `,"reason":"unevaluable_range"`, []string{"FASTVULN_STRICT=1"}, false, "no answer for e2e/lib@1.0.0"},
		{"hook off", "missing", "unknown", "", []string{"FASTVULN_HOOK=0"}, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			answer(c.database, c.verdict, c.extra)
			dir := project(t, "1.0.0")
			out, ok := composer(dir, c.env, "update")
			installed := read(dir, "vendor/e2e/lib/composer.json") != ""
			if ok != c.installed || installed != c.installed || !strings.Contains(out, c.want) {
				t.Fatalf("exit ok %v, installed %v, want %v and %q:\n%s", ok, installed, c.installed, c.want, out)
			}
			if lock := read(dir, "composer.lock"); (lock != "") != c.installed {
				t.Errorf("lock present: %v, want %v", lock != "", c.installed)
			}
		})
	}
	if got, want := read(root, "stdin"), `[{"ecosystem":"Packagist","name":"e2e\/lib","version":"1.0.0"}]`; got != want {
		t.Errorf("queries %s, want %s (the path package is not one)", got, want)
	}
	if args := read(root, "args"); !strings.HasPrefix(args, "check --stdin --json --trigger install:composer --sync") {
		t.Errorf("args %s", args)
	}

	answer("fresh", "not_vulnerable", "", extraClean)
	dir := project(t, "1.0.0")
	if out, ok := composer(dir, nil, "require", "e2e/extra:1.0.0"); !ok || read(dir, "vendor/e2e/extra/composer.json") == "" {
		t.Errorf("a clean batch of two was refused:\n%s", out)
	}

	// Refused commands on a project that has a lock leave it as it was.
	answer("fresh", "not_vulnerable", "")
	dir = project(t, "1.0.0")
	if out, ok := composer(dir, nil, "update"); !ok {
		t.Fatal(out)
	}
	lock := read(dir, "composer.lock")
	manifest := strings.Replace(read(dir, "composer.json"), `"e2e/lib":"1.0.0"`, `"e2e/lib":"1.1.0"`, 1)
	if err := os.WriteFile(filepath.Join(dir, "composer.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"update"}, {"require", "e2e/lib:1.1.0", "e2e/extra:1.0.0"}} {
		more := ""
		if args[0] == "require" {
			more = extraClean
		}
		answer("fresh", "vulnerable", finding("vulnerability", "critical"), more)
		out, ok := composer(dir, nil, args...)
		if ok || !strings.Contains(out, "critical vulnerability in e2e/lib") || read(dir, "composer.lock") != lock || read(dir, "composer.json") != manifest || !strings.Contains(read(dir, "vendor/e2e/lib/composer.json"), "1.0.0") {
			t.Errorf("composer %v: ok %v, or it changed the project:\n%s", args, ok, out)
		}
	}
	if err := os.RemoveAll(filepath.Join(dir, "vendor")); err != nil {
		t.Fatal(err)
	}
	matching := strings.Replace(manifest, `"e2e/lib":"1.1.0"`, `"e2e/lib":"1.0.0"`, 1)
	if err := os.WriteFile(filepath.Join(dir, "composer.json"), []byte(matching), 0o600); err != nil {
		t.Fatal(err)
	}
	answer("fresh", "vulnerable", finding("vulnerability", "critical"))
	if out, ok := composer(dir, nil, "install"); ok || !strings.Contains(out, "critical vulnerability in e2e/lib") || read(dir, "vendor/e2e/lib/composer.json") != "" {
		t.Errorf("install from the lock was not refused:\n%s", out)
	}

	uninstall := func() {
		t.Helper()
		if code := hookComposer("uninstall", stub, filepath.Join(root, "config"), &log, &log); code != 0 {
			t.Fatalf("hook uninstall: %d\n%s", code, log.String())
		}
		if global := read(home, "composer.json"); strings.Contains(global, "fastvuln") {
			t.Errorf("uninstall left %s", global)
		}
	}
	uninstall()
	// What an install that failed at its last step leaves behind.
	if out, ok := composer(root, nil, "global", "config", "allow-plugins."+composerPackage, "true"); !ok {
		t.Fatal(out)
	}
	uninstall()
	if out, ok := composer(dir, nil, "update"); !ok {
		t.Errorf("update after uninstall:\n%s", out)
	}
}

func TestComposerHookWithoutComposer(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	var log strings.Builder
	for _, action := range []string{"install", "uninstall"} {
		if code := hookComposer(action, "/bin/fastvuln", dir, &log, &log); code != 1 {
			t.Errorf("%s without composer: exit %d, want 1", action, code)
		}
	}
}

// composerRegistry serves a Composer repository on loopback with the given
// name@version packages.
func composerRegistry(t *testing.T, specs ...string) string {
	t.Helper()
	packages, zips := map[string]map[string]any{}, map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, ok := zips[r.URL.Path]; ok {
			_, _ = w.Write(body)
		} else if r.URL.Path == "/packages.json" {
			_ = json.NewEncoder(w).Encode(map[string]any{"packages": packages})
		} else {
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	for _, spec := range specs {
		name, version, _ := strings.Cut(spec, "@")
		path := "/" + name + "-" + version + ".zip"
		meta := map[string]any{"name": name, "version": version}
		manifest, _ := json.Marshal(meta)
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		f, err := w.Create("composer.json")
		if err == nil {
			_, err = f.Write(manifest)
		}
		if err == nil {
			err = w.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		zips[path] = b.Bytes()
		meta["dist"] = map[string]string{"type": "zip", "url": srv.URL + path}
		if packages[name] == nil {
			packages[name] = map[string]any{}
		}
		packages[name][version] = meta
	}
	return srv.URL
}
