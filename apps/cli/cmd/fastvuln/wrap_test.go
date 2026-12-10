package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

func TestWrapStrictUnknown(t *testing.T) {
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	t.Chdir(t.TempDir())
	plan := &installPlan{ecosystem: "npm", resolve: func(context.Context, []string) ([]fastvuln.Query, error) {
		return []fastvuln.Query{{Ecosystem: "npm", Name: "lodash", Version: "unparseable"}}, nil
	}}
	var stderr bytes.Buffer
	t.Setenv("FASTVULN_STRICT", "0")
	if code := checkInstall(&cmdLog{}, plan, &stderr); code != 0 || !strings.Contains(stderr.String(), "unparseable_version") {
		t.Fatalf("lenient check: exit %d, stderr %q", code, stderr.String())
	}
	stderr.Reset()
	t.Setenv("FASTVULN_STRICT", "1")
	if code := checkInstall(&cmdLog{}, plan, &stderr); code != fastvuln.ExitNoAnswer || !strings.Contains(stderr.String(), "unparseable_version") {
		t.Fatalf("strict check: exit %d, stderr %q", code, stderr.String())
	}
}

func lockJSON(deps map[string]string) string {
	var b strings.Builder
	b.WriteString(`{"name":"t","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"t","version":"1.0.0"}`)
	for name, v := range deps {
		b.WriteString(`,"node_modules/` + name + `":{"version":"` + v + `"}`)
	}
	b.WriteString("}}\n")
	return b.String()
}

// fakeNpm is an npm that, asked for --package-lock-only, adds its package
// arguments to package.json and writes them to package-lock.json.
func fakeNpm(t *testing.T, lock string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\necho \"$@\" >> \"$FAKE_LOG\"\ncase \"$*\" in *--package-lock-only*) echo changed > package.json; printf '%s' '" + lock + "' > package-lock.json;; esac\n"
	path := filepath.Join(dir, "npm")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_LOG", filepath.Join(dir, "log"))
	return path
}

func wrapEnv(t *testing.T, root string) {
	t.Setenv("FASTVULN_CACHE_DIR", root)
	t.Setenv("FASTVULN_SYNC", "0")
	t.Setenv("FASTVULN_NO_EVENTS", "1")
	t.Setenv("FASTVULN_ALLOW_STALE", "")
	t.Setenv("FASTVULN_FATAL_SEVERITY", "")
}

func TestWrapNpmRefusesAndRestores(t *testing.T) {
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	npm := fakeNpm(t, lockJSON(map[string]string{"lodash": "4.17.20"}))
	project := t.TempDir()
	t.Chdir(project)
	if err := os.WriteFile("package.json", []byte(`{"name":"t"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	plan, err := planNpm(npm, []string{"install", "lodash@4.17.20"}, nil)
	if err != nil || plan == nil || plan.resolve == nil {
		t.Fatalf("plan %+v, %v: want a resolution", plan, err)
	}
	var stderr bytes.Buffer
	l := &cmdLog{}
	if code := checkInstall(l, plan, &stderr); code != fastvuln.ExitFindings {
		t.Fatalf("exit %d, stderr %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "fastvuln blocked the install") || !strings.Contains(stderr.String(), "lodash@4.17.20") {
		t.Fatalf("stderr %s", stderr.String())
	}
	if pkg, _ := os.ReadFile("package.json"); string(pkg) != `{"name":"t"}` {
		t.Fatalf("package.json not restored: %s", pkg)
	}
	if exists("package-lock.json") {
		t.Fatal("a lockfile the resolution created was left behind")
	}
	log, _ := os.ReadFile(os.Getenv("FAKE_LOG"))
	if !strings.Contains(string(log), "install lodash@4.17.20 --package-lock-only --ignore-scripts") {
		t.Fatalf("resolution ran as %q", log)
	}
}

func TestWrapNpmOnlyFrozenCommandsUseExistingLock(t *testing.T) {
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	npm := fakeNpm(t, "")
	t.Chdir(t.TempDir())
	writeContractFile(t, "package.json", `{"dependencies":{"lodash":"^4.17.0"}}`)
	writeContractFile(t, "package-lock.json", `{"lockfileVersion":3,"packages":{
		"":{"dependencies":{"lodash":"^4.17.0"}},"node_modules/lodash":{"version":"4.17.21"}}}`)
	for _, args := range [][]string{{"ci"}, {"cit"}} {
		plan, err := planNpm(npm, args, nil)
		if err != nil || plan == nil || plan.lockfile == "" {
			t.Fatalf("%v: plan %+v, %v: want the lockfile", args, plan, err)
		}
		var stderr bytes.Buffer
		l := &cmdLog{}
		if code := checkInstall(l, plan, &stderr); code != 0 {
			t.Fatalf("%v: exit %d, stderr %s", args, code, stderr.String())
		}
	}
	for _, args := range [][]string{{"install"}, {"--loglevel", "warn", "i"}, {"update"}} {
		plan, err := planNpm(npm, args, nil)
		if err != nil || plan == nil || plan.resolve == nil || plan.lockfile != "" {
			t.Fatalf("%v: plan %+v, error %v: want a preview even with a matching lock", args, plan, err)
		}
		if plan.npm == nil || plan.npm.args[len(args)-1] != "ci" {
			t.Fatalf("%v: want frozen replay, got %+v", args, plan.npm)
		}
	}
	for _, args := range [][]string{{"run", "build"}, {"--version"}, {"view", "install"}} {
		if plan, _ := planNpm(npm, args, nil); plan != nil {
			t.Fatalf("%v: installs nothing, got plan %+v", args, plan)
		}
	}
}

func TestWrapNpmSeparatesRunnerAndInstallOptions(t *testing.T) {
	for _, args := range [][]string{
		{"-p", "exec", "--yes", "--", "fixture"},
		{"--yes", "exe", "--", "fixture"},
		{"create", "fixture"},
		{"ini", "fixture"},
	} {
		plan, err := planNpm("npm", args, nil)
		if err != nil || plan == nil || plan.runner == nil || plan.resolve == nil {
			t.Errorf("%v: want a checked runner plan, got %+v, %v", args, plan, err)
		}
	}
	for _, args := range [][]string{
		{"-p", "install", "fixture"},
		{"--depth", "1", "install", "fixture"},
		{"--depth", "1", "exec", "fixture"},
	} {
		if plan, err := planNpm("npm", args, nil); err == nil || plan != nil {
			t.Errorf("%v: want refusal, got %+v, %v", args, plan, err)
		}
	}
}

func TestWrapNpmPreviewsUnsatisfiedNewerLock(t *testing.T) {
	t.Chdir(t.TempDir())
	writeContractFile(t, "package.json", `{"dependencies":{"fixture":"^1.0.0"}}`)
	writeContractFile(t, "package-lock.json", `{"lockfileVersion":3,"packages":{
		"":{"dependencies":{"fixture":"^1.0.0"}},"node_modules/fixture":{"version":"2.0.0"}}}`)
	if err := os.Chtimes("package.json", time.Unix(1, 0), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"install", "install-test"} {
		plan, err := planNpm("npm", []string{sub}, nil)
		if err != nil || plan == nil || plan.resolve == nil || plan.lockfile != "" {
			t.Fatalf("%s: plan %+v, error %v: want a preview of the unsatisfied lock", sub, plan, err)
		}
	}
}

func TestWrapNpmInstallTestPreview(t *testing.T) {
	for _, sub := range []string{"install-test", "it", "installTest", "install-t"} {
		t.Run(sub, func(t *testing.T) {
			npm := fakeNpm(t, lockJSON(map[string]string{"fixture": "1.0.0"}))
			t.Chdir(t.TempDir())
			if err := os.WriteFile("package.json", []byte("{}"), 0o644); err != nil {
				t.Fatal(err)
			}
			args := []string{"--loglevel", "warn", sub, "--tag", "next", "--", "fixture"}
			plan, err := planNpm(npm, args, nil)
			if err != nil || plan == nil || plan.resolve == nil {
				t.Fatalf("plan %+v, %v: want a preview", plan, err)
			}
			if _, err := plan.resolve(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			want := "--loglevel warn install --tag next --package-lock-only --ignore-scripts --no-audit --no-fund --loglevel=error -- fixture"
			if log, err := os.ReadFile(os.Getenv("FAKE_LOG")); err != nil || strings.TrimSpace(string(log)) != want {
				t.Fatalf("preview %q, %v, want %q", log, err, want)
			}
			if args[2] != sub {
				t.Fatalf("caller's argv changed: %v", args)
			}
			if plan.npm == nil || plan.npm.args[2] != "install-ci-test" {
				t.Fatalf("want frozen replay and test phase, got %+v", plan.npm)
			}
		})
	}
}

func TestWrapNpmGlobalLocation(t *testing.T) {
	for _, args := range [][]string{
		{"-g", "install", "fixture"},
		{"-g", "true", "install", "fixture"},
		{"--location", "global", "install", "fixture"},
		{"--location=global", "install", "fixture"},
		{"install", "--location", "global", "fixture"},
		{"install", "--location=global", "fixture"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			npm := fakeNpm(t, lockJSON(map[string]string{"fixture": "1.0.0"}))
			t.Chdir(t.TempDir()) // No project: the plan must use its global scratch directory.
			plan, err := planNpm(npm, args, nil)
			if err != nil || plan == nil || plan.resolve == nil || len(plan.backup) != 0 {
				t.Fatalf("plan %+v, %v: want global resolution", plan, err)
			}
			qs, err := plan.resolve(t.Context(), nil)
			if err != nil || len(qs) != 1 || qs[0].Name != "fixture" {
				t.Fatalf("queries %+v, %v", qs, err)
			}
			log, _ := os.ReadFile(os.Getenv("FAKE_LOG"))
			if !strings.Contains(string(log), "install fixture --global=false --location=project --package-lock-only --ignore-scripts") ||
				strings.Contains(string(log), "location=global") || strings.Contains(string(log), "global=true") || exists("package-lock.json") {
				t.Fatalf("global preview %q or lockfile left in caller", log)
			}
		})
	}
}

func TestWrapUvPlans(t *testing.T) {
	t.Setenv(allowSourceBuild, "0")
	project := t.TempDir()
	t.Chdir(project)
	if p, err := planUv("uv", []string{"sync"}); p != nil || err == nil {
		t.Fatalf("no pyproject.toml: plan %+v, error %v", p, err)
	}
	if err := os.WriteFile("pyproject.toml", []byte("[project]\nname = \"t\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p, _ := planUv("uv", []string{"sync"}); p == nil || p.resolve == nil || !slices.Contains(p.backup, filepath.Join(project, "uv.lock")) {
		t.Fatalf("no lockfile: plan %+v, want uv lock", p)
	}
	if err := os.WriteFile("uv.lock", []byte("version = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p, _ := planUv("uv", []string{"run", "pytest"}); p == nil || p.resolve == nil || !slices.Contains(p.python.args, "--locked") {
		t.Fatalf("run: plan %+v, want a freshness check and locked run", p)
	}
	for _, args := range [][]string{{"sync"}, {"--directory", project, "sync", "--frozen"}, {"--allow-insecure-host", "localhost", "sync"}} {
		if p, _ := planUv("uv", args); p == nil || p.resolve == nil || !slices.Contains(p.python.args, "--frozen") {
			t.Fatalf("%v: plan %+v, want a frozen sync probe", args, p)
		}
	}
	if p, _ := planUv("uv", []string{"add", "httpx"}); p == nil || p.resolve == nil {
		t.Fatalf("add: plan %+v, want a resolution", p)
	}
	for _, args := range [][]string{{"run", "--no-sync", "x"}, {"pip", "list"}, {"--version"}} {
		if p, _ := planUv("uv", args); p != nil {
			t.Fatalf("%v: installs nothing, got plan %+v", args, p)
		}
	}
	if p, _ := planUv("uv", []string{"pip", "install", "httpx"}); p == nil || p.resolve == nil {
		t.Fatalf("uv pip install: plan %+v", p)
	}
}

func TestUvDryRunOutput(t *testing.T) {
	valid := `{"schema":{"version":"preview"},"dry_run":true,"changes":[{"name":"idna","version":"3.10","action":"installed"}]}`
	for _, test := range []struct {
		json, logs string
		want       string
	}{
		{valid, " + idna==3.10\n", ""},
		{valid, "", "cannot verify package origin in uv dry-run plan: a source build could run package code before the check; set FASTVULN_ALLOW_SOURCE_BUILD=1"},
		{valid, " + idna @ https://example.invalid/idna.whl\n", "direct reference"},
		{`{"schema":{"version":"preview"},"dry_run":true,"changes":[]}`, "", ""},
		{`{"schema":{"version":"preview"},"dry_run":true}`, "", "unrecognized"},
		{"", "", "cannot read"},
		{"plain text", "", "cannot read"},
	} {
		qs, err := uvPlanQueries([]byte(test.json), []byte(test.logs), false, false)
		if test.want != "" {
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("plan %q, log %q: got error %v, want %q", test.json, test.logs, err, test.want)
			}
			continue
		}
		want := 0
		if test.json == valid {
			want = 1
		}
		if err != nil || len(qs) != want {
			t.Errorf("plan %q: got %v, %v, want %d queries", test.json, qs, err, want)
		}
	}
}

func TestUvResolutionOnlyUsesNoBuild(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, args := range [][]string{
		{"lock"}, {"add", "--no-sync", "demo"}, {"remove", "--no-sync", "demo"},
		{"remove", "--frozen", "demo"}, {"remove", "--script", "task.py", "demo"}, {"tree"}, {"export"},
		{"check"}, {"audit"}, {"version", "--bump", "patch"}, {"build"},
		{"pip", "compile", "requirements.in"}, {"workspace", "metadata"}, {"tool", "install", "demo"},
	} {
		for _, optIn := range []string{"0", "1"} {
			t.Setenv(allowSourceBuild, optIn)
			p, err := planUv("uv", args)
			if err != nil || p == nil || p.python == nil || p.resolve != nil || slices.Contains(p.python.args, "--no-build") != (optIn == "0") {
				t.Errorf("%v with source opt-in %s: plan %+v, error %v", args, optIn, p, err)
			}
		}
	}
}

func TestUvRemoveNoSyncEnv(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("UV_FROZEN", "0")
	t.Setenv("UV_NO_SYNC", "On")
	args := []string{"remove", "demo"}
	if p, err := planUv("uv", args); err != nil || p == nil || p.resolve != nil {
		t.Fatalf("UV_NO_SYNC=On: plan %+v, error %v", p, err)
	}
	t.Setenv("UV_NO_SYNC", "sometimes")
	if p, err := planUv("uv", args); p != nil || err == nil || !strings.Contains(err.Error(), "UV_NO_SYNC") {
		t.Fatalf("invalid UV_NO_SYNC: plan %+v, error %v", p, err)
	}
}

func TestUvRemoveRollbackPreservesConcurrentEdits(t *testing.T) {
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	for key, value := range map[string]string{
		"FASTVULN_PROXY": "0", "FASTVULN_HOOK": "1", "FASTVULN_SOURCES": "osv", allowSourceBuild: "0",
		"UV_NO_SYNC": "0", "UV_FROZEN": "0", "UV_WORKING_DIR": "", "UV_PROJECT": "",
		"UV_CONSTRAINT": "", "UV_OVERRIDE": "",
	} {
		t.Setenv(key, value)
	}
	bin := fakePythonTool(t, `
case "$1" in
--version) echo 'uv 0.13.12';;
remove)
    printf '[project]\nname = "fixture"\n' > pyproject.toml
    printf 'version = 1\n' > uv.lock;;
sync)
    case " $* " in
    *" --dry-run "*)
        echo '{"schema":{"version":"preview"},"dry_run":true,"sync":{"changes":[]}}'
        exit 0;;
    esac
    # A separate editor saves while the wrapper is waiting for this sync.
    sh -c 'if [ "$REMOVE_EDIT" = "1" ]; then rm "$EDIT_TARGET"; else printf "# saved by editor\n" > "$EDIT_TARGET"; fi'
    exit 7;;
esac
`)
	dir := filepath.Dir(bin)
	if err := os.Rename(bin, filepath.Join(dir, "uv")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	for _, tc := range []struct {
		name, target string
		deleted      bool
	}{
		{"manifest saved", "pyproject.toml", false},
		{"lock saved", "uv.lock", false},
		{"lock deleted", "uv.lock", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			t.Setenv("EDIT_TARGET", tc.target)
			if tc.deleted {
				t.Setenv("REMOVE_EDIT", "1")
			} else {
				t.Setenv("REMOVE_EDIT", "0")
			}
			before := map[string]string{
				"pyproject.toml": "[project]\nname = \"fixture\"\ndependencies = [\"demo\"]\n",
				"uv.lock":        "version = 1\n# original lock\n",
			}
			for path, contents := range before {
				if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var stderr bytes.Buffer
			if code := wrap("uv", []string{"remove", "demo"}, nil, io.Discard, &stderr); code != 7 {
				t.Fatalf("final sync exit = %d, want 7: %s", code, &stderr)
			}
			for path, want := range before {
				got, err := os.ReadFile(path)
				if path == tc.target {
					if tc.deleted {
						if !os.IsNotExist(err) {
							t.Errorf("%s: want editor deletion, got %q (%v)", path, got, err)
						}
						continue
					}
					want = "# saved by editor\n"
				}
				if err != nil || string(got) != want {
					t.Errorf("%s: got %q (%v), want %q", path, got, err, want)
				}
			}
			if !strings.Contains(stderr.String(), "not rolled back") || !strings.Contains(stderr.String(), tc.target) {
				t.Errorf("no rollback diagnostic for %s: %s", tc.target, &stderr)
			}
		})
	}
}

func TestPipReportQueries(t *testing.T) {
	hash := strings.Repeat("a", 64)
	archive := `"archive_info":{"hashes":{"sha256":"` + hash + `"}}`
	report := `{"version":"1","install":[
	  {"is_direct":false,"download_info":{"url":"https://files/x.whl",` + archive + `},"metadata":{"name":"PyYAML","version":"5.3"}},
	  {"is_direct":true,"download_info":{"url":"file:///local.whl",` + archive + `},"metadata":{"name":"local","version":"0.1"}}]}`
	qs, reqs, err := pipReport([]byte(report), true, pipInputs{})
	if err != nil {
		t.Fatal(err)
	}
	if len(qs) != 1 || qs[0] != (fastvuln.Query{Ecosystem: "PyPI", Name: "PyYAML", Version: "5.3"}) {
		t.Fatalf("queries %+v", qs)
	}
	if !slices.Equal(reqs, []pipArchive{{"PyYAML", "5.3", "https://files/x.whl", hash, false}, {"local", "0.1", "file:///local.whl", hash, false}}) {
		t.Fatalf("requirements %v", reqs)
	}
	if _, _, err := pipReport([]byte(report), false, pipInputs{}); err == nil || !strings.Contains(err.Error(), allowSourceBuild+"=1") {
		t.Fatalf("direct report: %v", err)
	}
	for _, tc := range []struct{ body, want string }{
		{strings.ReplaceAll(report, hash, ""), "no SHA-256 hash"},
		{strings.ReplaceAll(report, `"url":"file:///local.whl",`+archive, `"url":"file:///local","dir_info":{}`), "cannot pin a pip directory"},
		{`{"version":"1"}`, "unrecognized pip install report"},
	} {
		if _, _, err := pipReport([]byte(tc.body), true, pipInputs{}); err == nil || !strings.Contains(err.Error(), tc.want) ||
			!strings.Contains(err.Error(), "FASTVULN_HOOK=0") {
			t.Errorf("pip report: got %v, want %q with recovery", err, tc.want)
		}
	}
	if p, _ := planPip("pip", []string{"--python", "/x", "install", "PyYAML"}); p == nil || p.ecosystem != "PyPI" {
		t.Fatalf("pip install: plan %+v", p)
	}
	for _, args := range [][]string{{"list"}, {"download", "x"}} {
		if p, _ := planPip("pip", args); p != nil {
			t.Fatalf("%v: plan %+v", args, p)
		}
	}
}

func TestPipInputPinsAndTransport(t *testing.T) {
	t.Setenv(allowSourceBuild, "0")
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("inputs/wheels", 0o755); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 64)
	extra := strings.Repeat("b", 128)
	for name, contents := range map[string]string{
		"main.txt": "-r inputs/base.txt\n",
		"inputs/base.txt": "--index-url https://example.invalid/simple\n--extra-index-url https://example.invalid/extra\n" +
			"--trusted-host example.invalid\n-f wheels\nDemo_Project==1 --hash=sha256:" + hash + " \\\n --hash sha512:" + extra + "\n",
		"cert.txt": "--cert fixture.pem\n",
	} {
		if err := os.WriteFile(name, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := planPip("pip", []string{"install", "--cert", "fixture.pem", "-r", "main.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(plan.pip.download, "--cert") || len(plan.pip.inputs.transport) != 4 ||
		!strings.HasSuffix(plan.pip.inputs.transport[3], "/inputs/wheels") {
		t.Fatalf("download opts %v, requirements transport %v", plan.pip.download, plan.pip.inputs.transport)
	}
	u := &url.URL{Scheme: "https", Host: "example.invalid", Path: "/demo.whl"}
	if got := plan.pip.inputs.pins("demo-project", u); len(got) != 1 ||
		!slices.Equal(got[0], []pipHash{{"sha256", hash}, {"sha512", extra}}) {
		t.Fatalf("hash pins %v", got)
	}
	if _, err := planPip("pip", []string{"install", "-r", "cert.txt"}); err == nil ||
		!strings.Contains(err.Error(), "pass --cert FILE on the command line") {
		t.Fatalf("unsupported file --cert: %v", err)
	}
}

func TestPipDownloadConfigCopiesInstallTransport(t *testing.T) {
	cfg, err := parsePipConfig(`global.cert='/global/ca.pem'
install.cert="C:\\Team's CA.pem"
install.client-cert='/team/client.pem'
install.index-url='https://example.invalid/simple/'
install.extra-index-url='https://one.invalid/simple/\nhttps://two.invalid/simple/'
download.cert='/other/ca.pem'
download.trusted-host='other.invalid'
:env:.index-url='https://env.invalid/simple/'
INSTALL.trusted-host='ignored.invalid'`)
	if err != nil {
		t.Fatal(err)
	}
	_, download, ok := strings.Cut(cfg.downloadINI(), "[download]\n")
	if !ok {
		t.Fatal("missing download configuration")
	}
	for _, want := range []string{
		"cert = C:\\Team's CA.pem\n", "client-cert = /team/client.pem\n", "index-url = https://example.invalid/simple/\n",
		"extra-index-url = https://one.invalid/simple/\n    https://two.invalid/simple/\n", "trusted-host = \n",
	} {
		if !strings.Contains(download, want) {
			t.Errorf("download configuration %q lacks %q", download, want)
		}
	}
	for _, unwanted := range []string{"/other/ca.pem", "other.invalid", "ignored.invalid", "env.invalid"} {
		if strings.Contains(download, unwanted) {
			t.Errorf("download configuration must not persist %q", unwanted)
		}
	}
}

func TestPipReportPreservesArchiveSubdirectory(t *testing.T) {
	report := `{"version":"1","install":[{"is_direct":true,"metadata":{"name":"demo","version":"1"},"download_info":{
"url":"https://example.invalid/demo.tar.gz","subdirectory":"src/project+child","archive_info":{"hashes":{"sha256":"` +
		strings.Repeat("a", 64) + `"}}}}]}`
	_, archives, err := pipReport([]byte(report), true, pipInputs{})
	if err != nil || len(archives) != 1 || archives[0].url != "https://example.invalid/demo.tar.gz#subdirectory=src/project+child" {
		t.Fatalf("archives %v, error %v", archives, err)
	}
	bad := strings.Replace(report, "project+child", "project&child", 1)
	if _, _, err := pipReport([]byte(bad), true, pipInputs{}); err == nil {
		t.Fatal("accepted an ambiguous fragment value")
	}
}

func TestSealPipArchiveRequiresEveryPinSet(t *testing.T) {
	data := []byte("fixture archive")
	file := filepath.Join(t.TempDir(), "fixture.whl")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	hash, strong := fmt.Sprintf("%x", sha256.Sum256(data)), fmt.Sprintf("%x", sha512.Sum512(data))
	if got, err := sealPipArchive(file, [][]pipHash{{{"sha256", hash}}, {{"sha512", strong}}}); err != nil || got != hash {
		t.Fatalf("valid user pins: %q, %v", got, err)
	}
	if _, err := sealPipArchive(file, [][]pipHash{{{"sha256", hash}}, {{"sha256", strings.Repeat("0", 64)}}}); err == nil {
		t.Fatal("one matching pin must not replace a second pin set")
	}
}

func TestPythonWrapperBuildFlags(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in")
	}
	t.Chdir(t.TempDir())
	for name, data := range map[string]string{
		"pyproject.toml": "[project]\nname = \"t\"\nversion = \"1.0.0\"\n",
		"req.txt":        "demo==1",
		"uv.lock":        "version = 1",
		"fake":           "#!/bin/sh\ncase \"$*\" in --version) echo 'uv 0.13.12'; exit 0;; *'config list') exit 0;; esac\nprintf '%s\\n' \"$*\" > argv\nexit 1\n",
	} {
		if err := os.WriteFile(name, []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bin, err := filepath.Abs("fake")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		tool string
		args []string
		flag string
	}{
		{"pip", []string{"--timeout", "1", "install", "--", "demo"}, "--only-binary=:all:"},
		{"uv", []string{"pip", "install", "demo"}, "--no-build"},
		{"uv", []string{"pip", "sync", "req.txt"}, "--no-build"},
		{"uv", []string{"add", "demo"}, "--no-build"},
		{"uv", []string{"sync", "--frozen"}, "--no-build"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			for _, optIn := range []string{"0", "1"} {
				t.Setenv(allowSourceBuild, optIn)
				plan, err := planInstall(tc.tool, bin, tc.args, nil)
				if err != nil || plan == nil || plan.resolve == nil {
					t.Fatalf("plan %+v, %v", plan, err)
				}
				wantFlag := optIn == "0"
				if got := plan.python.args; slices.Contains(got, tc.flag) != wantFlag || !wantFlag && !slices.Equal(got, tc.args) {
					t.Fatalf("real command %q; want build restriction: %t", got, wantFlag)
				}
				if tc.tool == "pip" && wantFlag && slices.Index(plan.python.args, tc.flag) >= slices.Index(plan.python.args, "--") {
					t.Fatal("pip build option was appended after --")
				}
				var stderr bytes.Buffer
				if code := checkInstall(&cmdLog{}, plan, &stderr); code != fastvuln.ExitNoAnswer ||
					strings.Contains(stderr.String(), "warning: "+allowSourceBuild) == wantFlag {
					t.Fatalf("exit %d, stderr %s", code, &stderr)
				}
				called, err := os.ReadFile("argv")
				if err != nil || slices.Contains(strings.Fields(string(called)), tc.flag) != wantFlag {
					t.Fatalf("resolver command %q, %v; want build restriction: %t", called, err, wantFlag)
				}
			}
		})
	}
}

func TestPythonWrapperRefusesDirectRequirements(t *testing.T) {
	t.Chdir(t.TempDir())
	for name, data := range map[string]string{
		"nested.txt": "demo==1\n-r source.txt\n",
		"source.txt": "demo @ \\\nfile:///src/demo\n",
	} {
		if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	for _, tool := range []string{"pip", "uv"} {
		if err := os.WriteFile(filepath.Join(dir, tool), []byte("not an executable"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv("FASTVULN_HOOK", "1")
	t.Setenv(allowSourceBuild, "0")
	for _, tc := range []struct {
		tool string
		args []string
	}{
		{"pip", []string{"install", "git+https://example.invalid/demo.git"}},
		{"pip", []string{"install", "--", "./demo"}},
		{"pip", []string{"install", "-rnested.txt"}},
		{"uv", []string{"pip", "install", "demo @ https://example.invalid/demo.whl"}},
		{"uv", []string{"pip", "sync", "nested.txt"}},
	} {
		var stderr bytes.Buffer
		if code := wrap(tc.tool, tc.args, nil, nil, &stderr); code != fastvuln.ExitNoAnswer ||
			!strings.Contains(stderr.String(), "package code before the check") ||
			!strings.Contains(stderr.String(), allowSourceBuild+"=1") {
			t.Errorf("%v: exit %d, stderr %s", tc.args, code, &stderr)
		}
	}
	t.Setenv(allowSourceBuild, "1")
	p, err := planPip("pip", []string{"install", "-r", "nested.txt"})
	if err != nil || p == nil || !p.python.allowSource {
		t.Fatalf("opted-in direct reference: %+v, %v", p, err)
	}
}

func TestUvSyncChecksSelectedLockEntries(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv(allowSourceBuild, "0")
	for name, data := range map[string]string{
		"pyproject.toml": "[project]\nname = \"t\"\nversion = \"1.0.0\"\n",
		"uv.lock": `[[package]]
name = "demo"
version = "1"
source = { registry = "https://example.invalid/simple" }
wheels = [{ url = "https://example.invalid/demo.whl" }]

[[package]]
name = "optional"
version = "1"
source = { registry = "https://example.invalid/simple" }
sdist = { url = "https://example.invalid/optional.tar.gz" }
`,
	} {
		if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bin := fakePythonTool(t, `
case "$1" in
	--version) echo 'uv 0.13.12';;
	lock) printf '%s\n' "$@" > lock.argv;;
	sync)
		printf '%s\n' "$@" > sync.argv
		printf '%s' "$TEST_UV_PLAN";;
esac
`)
	t.Setenv("TEST_UV_PLAN", `{"schema":{"version":"preview"},"dry_run":true,"sync":{"changes":[{"name":"demo","version":"1","action":"installed"}]}}`)
	p, err := planUv(bin, []string{"sync", "--index-url", "https://example.invalid/simple", "--config-file=uv.toml", "--no-dev", "--group", "test"})
	if err != nil || p == nil || p.resolve == nil {
		t.Fatalf("uv sync: %+v, %v", p, err)
	}
	qs, err := p.resolve(context.Background(), nil)
	if err != nil || len(qs) != 1 || qs[0].Name != "demo" {
		t.Fatalf("unselected source prevented wheel install: %v, %v", qs, err)
	}
	lockArgs, err := os.ReadFile("lock.argv")
	if err != nil || !strings.Contains(string(lockArgs), "--index-url\nhttps://example.invalid/simple\n--config-file=uv.toml\n") ||
		strings.Contains(string(lockArgs), "--group") {
		t.Fatalf("lock flags %q, %v", lockArgs, err)
	}
	syncArgs, err := os.ReadFile("sync.argv")
	if err != nil || !strings.Contains(string(syncArgs), "--frozen\n") || !strings.Contains(string(syncArgs), "--no-dev\n--group\ntest\n") ||
		!strings.Contains(string(syncArgs), "--reinstall\n") || !slices.Contains(p.python.args, "--frozen") || slices.Contains(p.python.args, "--reinstall") {
		t.Fatalf("probe %q, real %q, %v", syncArgs, p.python.args, err)
	}
	t.Setenv("TEST_UV_PLAN", `{"schema":{"version":"preview"},"dry_run":true,"sync":{"changes":[{"name":"optional","version":"1","action":"installed"}]}}`)
	p, err = planUv(bin, []string{"sync", "--frozen", "--extra", "source"})
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := checkInstall(&cmdLog{}, p, &stderr); code != fastvuln.ExitNoAnswer || !strings.Contains(stderr.String(), "no wheel for optional") {
		t.Fatalf("selected source: exit %d, stderr %s", code, &stderr)
	}
}

func fakePythonTool(t *testing.T, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in")
	}
	path := filepath.Join(t.TempDir(), "python-manager")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPipRefusesUninspectedOptions(t *testing.T) {
	t.Setenv(allowSourceBuild, "0")
	for _, args := range [][]string{
		{"install", "-qr", "requirements.txt"},
		{"install", "--requirements-from-script", "task.py"},
		{"--prox", "https://example.invalid", "install", "demo"},
	} {
		if p, err := planPip("pip", args); p != nil || err == nil {
			t.Errorf("%v: plan %+v, error %v", args, p, err)
		}
	}
	t.Chdir(t.TempDir())
	bin := fakePythonTool(t, `
if [ "$1" = config ]; then
	printf '%s\n' "$TEST_PIP_CONFIG"
else
	touch install-invoked
fi
`)
	for _, config := range []string{
		"install.requirement='requirements.txt'",
		":env:.editable='demo'",
		"global.unrecognized='set'",
	} {
		t.Setenv("TEST_PIP_CONFIG", config)
		p, err := planPip(bin, []string{"install", "demo"})
		if err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		if code := checkInstall(&cmdLog{}, p, &stderr); code != fastvuln.ExitNoAnswer ||
			!strings.Contains(stderr.String(), "pip configuration") {
			t.Errorf("%s: exit %d, stderr %s", config, code, &stderr)
		}
		if exists("install-invoked") {
			t.Fatal("pip install ran with uninspected configuration")
		}
	}
}

func TestPipProbeKeepsItsOwnReport(t *testing.T) {
	t.Setenv(allowSourceBuild, "0")
	t.Chdir(t.TempDir())
	bin := fakePythonTool(t, `
if [ "$1" = config ]; then
	printf "%s\n" "global.index-url='https://example.invalid/simple'" "install.no-binary='demo'"
	exit 0
fi
report=
while [ "$#" -gt 0 ]; do
	case "$1" in
		--report) report=$2; shift;;
		--report=*) report=${1#--report=};;
	esac
	shift
done
printf '{"version":"1","install":[{"metadata":{"name":"demo","version":"1"},"download_info":{"url":"https://example.invalid/demo.whl","archive_info":{"hashes":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}]}' > "$report"
`)
	for _, reportArg := range [][]string{{"--report", "caller.json"}, {"--report=caller.json"}} {
		args := append([]string{"install", "demo"}, reportArg...)
		p, err := planPip(bin, args)
		if err != nil {
			t.Fatal(err)
		}
		qs, err := p.resolve(context.Background(), nil)
		if err != nil || len(qs) != 1 || !slices.Equal(p.python.args[:len(args)], args) || exists("caller.json") {
			t.Errorf("probe queries %v, error %v, install args %v", qs, err, p.python.args)
		}
		if slices.Contains(p.pip.args, "demo") || !slices.Equal(p.pip.args[1:1+len(reportArg)], reportArg) || len(p.pip.archives) != 1 {
			t.Errorf("replay flags %v, pinned archives %v", p.pip.args, p.pip.archives)
		}
	}
}

func TestUvRefusesUncheckedUpgradeAndRunInputs(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv(allowSourceBuild, "0")
	for _, args := range [][]string{{"run", "pytest"}, {"sync", "--script", "task.py"}} {
		if p, err := planUv("uv", args); p != nil || err == nil {
			t.Errorf("%v without a project: plan %+v, error %v", args, p, err)
		}
	}
	for _, name := range []string{"pyproject.toml", "uv.lock"} {
		if err := os.WriteFile(name, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"sync", "--upgrade"}, {"sync", "-Pdemo"}, {"run", "--with-editable", "demo", "pytest"},
		{"run", "--no-sync", "--with-requirements=req.txt", "pytest"}, {"run", "task.py"},
		{"run", "--script", "task"}, {"run", "--no-project", "pytest"}, {"run", "-qw", "demo", "pytest"},
	} {
		if p, err := planUv("uv", args); p != nil || err == nil {
			t.Errorf("%v: plan %+v, error %v", args, p, err)
		}
	}
	p, err := planUv("uv", []string{"run", "pytest", "--no-sync", "--with", "fixture"})
	if err != nil || p == nil || p.resolve == nil ||
		!slices.Equal(p.python.args, []string{"run", "--no-build", "--locked", "pytest", "--no-sync", "--with", "fixture"}) {
		t.Fatalf("command arguments changed the uv gate: %+v, %v", p, err)
	}
}

func TestUvPipRejectsUnreadableProbe(t *testing.T) {
	t.Setenv(allowSourceBuild, "0")
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	bin := fakePythonTool(t, "if [ \"$1\" = --version ]; then echo 'uv 0.13.12'; else echo 'unrecognized output'; fi\n")
	p, err := planUv(bin, []string{"pip", "install", "demo"})
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := checkInstall(&cmdLog{}, p, &stderr); code != fastvuln.ExitNoAnswer ||
		!strings.Contains(stderr.String(), "cannot read uv install plan") || !strings.Contains(stderr.String(), "FASTVULN_HOOK=0") {
		t.Fatalf("exit %d, stderr %s", code, &stderr)
	}
}

func TestUvRefusesUnknownGlobalOption(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executable stand-in")
	}
	t.Setenv("FASTVULN_HOOK", "1")
	t.Setenv("FASTVULN_NO_EVENTS", "1")
	t.Chdir(t.TempDir())
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "uv"), []byte("not an executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	for _, args := range [][]string{
		{"--future-option", "value", "sync"},
		{"--future-option", "value", "run", "pytest"},
		{"--future-option=value", "run", "pytest"},
		{"pip", "--future-option", "value", "install", "demo"},
	} {
		var stderr bytes.Buffer
		if code := wrap("uv", args, nil, nil, &stderr); code != fastvuln.ExitNoAnswer ||
			!strings.Contains(stderr.String(), "unsupported uv global option --future-option") ||
			!strings.Contains(stderr.String(), "FASTVULN_HOOK=0") {
			t.Errorf("%v: exit %d, stderr %s", args, code, &stderr)
		}
	}
}

func TestUvPreviewVersionGate(t *testing.T) {
	t.Setenv(allowSourceBuild, "0")
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	t.Chdir(t.TempDir())
	bin := fakePythonTool(t, `
if [ "$1" = --version ]; then
	printf 'uv %s\n' "$TEST_UV_VERSION"
	printf 'version\n' >> invoked
else
	printf 'probe\n' >> invoked
	printf '%s' '{"schema":{"version":"preview"},"dry_run":true,"changes":[]}'
fi
`)
	for _, tc := range []struct{ version, calls, hint string }{
		{"0.13.11", "version\n", "uv 0.13.12 or newer"},
		{"0.13.12", "version\nprobe\n", ""},
		{"0.14.0", "version\nprobe\n", ""},
	} {
		t.Run(tc.version, func(t *testing.T) {
			t.Setenv("TEST_UV_VERSION", tc.version)
			if err := os.WriteFile("invoked", nil, 0o600); err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			p, err := planUv(bin, []string{"pip", "install", "demo"})
			if err != nil {
				t.Fatal(err)
			}
			code := checkInstall(&cmdLog{}, p, &stderr)
			wantCode := 0
			if tc.hint != "" {
				wantCode = fastvuln.ExitNoAnswer
				if !strings.Contains(stderr.String(), tc.hint) || !strings.Contains(stderr.String(), "FASTVULN_HOOK=0") {
					t.Errorf("stderr %s, want %q and FASTVULN_HOOK=0", &stderr, tc.hint)
				}
			}
			if code != wantCode {
				t.Errorf("exit %d, stderr %s", code, &stderr)
			}
			if got, err := os.ReadFile("invoked"); err != nil || string(got) != tc.calls {
				t.Errorf("called %q, %v, want %q", got, err, tc.calls)
			}
		})
	}
}

func TestPythonRefusalRemedies(t *testing.T) {
	t.Setenv(allowSourceBuild, "0")
	t.Chdir(t.TempDir())
	for _, file := range []string{"pyproject.toml", "uv.lock"} {
		if err := os.WriteFile(file, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		tool string
		args []string
		want string
	}{
		{"pip", []string{"install", "-qr", "req.txt"}, "FASTVULN_HOOK=0"},
		{"uv", []string{"sync", "--upgrade"}, "uv lock --upgrade"},
		{"uv", []string{"run", "-Pdemo", "pytest"}, "uv lock --upgrade-package"},
		{"uv", []string{"run", "--with-editable", "demo", "pytest"}, "fastvuln uv add"},
		{"uv", []string{"run", "task.py"}, "FASTVULN_HOOK=0"},
		{"uv", []string{"sync", "--script", "task.py"}, "FASTVULN_HOOK=0"},
		{"uv", []string{"run", "-qw", "demo", "pytest"}, "FASTVULN_HOOK=0"},
	} {
		if _, err := planInstall(tc.tool, tc.tool, tc.args, nil); err == nil ||
			strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %v: error %v, want one line with %q", tc.tool, tc.args, err, tc.want)
		}
	}
	for _, tc := range []struct{ config, command string }{
		{":env:.requirement='req.txt'", "fastvuln pip install -r FILE"},
		{":env:.constraint='constraints.txt'", "fastvuln pip install -c FILE"},
	} {
		if _, err := parsePipConfig(tc.config); err == nil || !strings.Contains(err.Error(), tc.command) {
			t.Errorf("%s: error %v, want %q", tc.config, err, tc.command)
		}
	}
	if err := os.Remove("uv.lock"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"run", "pytest"}, "run fastvuln uv sync or uv lock first"},
		{[]string{"sync", "--frozen"}, "uv.lock is missing; run uv lock first"},
	} {
		if _, err := planUv("uv", tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("uv %v: error %v, want %q", tc.args, err, tc.want)
		}
	}
}

func TestJudge(t *testing.T) {
	t.Setenv("FASTVULN_ALLOW_STALE", "")
	t.Setenv("FASTVULN_FATAL_SEVERITY", "")
	fresh := fastvuln.Database{Status: localdb.Fresh}
	rep := func(db fastvuln.Database, findings ...fastvuln.Finding) *fastvuln.Report {
		return &fastvuln.Report{Database: db, Results: []fastvuln.Result{{Ecosystem: "npm", Name: "p", Version: "1", Findings: findings}}}
	}
	medium := fastvuln.Finding{IDs: []string{"GHSA-m"}, Kind: vulndb.KindVuln, Severity: vulndb.SeverityMedium}
	high := fastvuln.Finding{IDs: []string{"GHSA-h"}, Kind: vulndb.KindVuln, Severity: vulndb.SeverityHigh}
	mal := fastvuln.Finding{IDs: []string{"MAL-1"}, Kind: vulndb.KindMalware, Severity: vulndb.SeverityUnknown}

	var warn bytes.Buffer
	if msg := judge(rep(fresh, medium), "npm", &warn); msg != "" || !strings.Contains(warn.String(), "medium vulnerability in p@1") {
		t.Fatalf("medium: refused %q, warned %q", msg, warn.String())
	}
	if msg := judge(rep(fresh, high), "npm", &warn); !strings.Contains(msg, "GHSA-h") {
		t.Fatalf("high not refused: %q", msg)
	}
	t.Setenv("FASTVULN_FATAL_SEVERITY", "none")
	if msg := judge(rep(fresh, high), "npm", &warn); msg != "" {
		t.Fatalf("none: refused %q", msg)
	}
	if msg := judge(rep(fresh, mal), "npm", &warn); !strings.Contains(msg, "malicious package") {
		t.Fatalf("malware not refused under none: %q", msg)
	}
	stale := fastvuln.Database{Status: localdb.Stale, MaxAgeSeconds: 7200}
	if msg := judge(rep(stale), "npm", &warn); !strings.Contains(msg, "stale") {
		t.Fatalf("stale not refused: %q", msg)
	}
	t.Setenv("FASTVULN_ALLOW_STALE", "1")
	if msg := judge(rep(stale), "npm", &warn); msg != "" {
		t.Fatalf("allowed stale refused: %q", msg)
	}
	if msg := judge(rep(fastvuln.Database{Status: localdb.Missing}), "npm", &warn); !strings.Contains(msg, "no local database") {
		t.Fatalf("missing not refused under ALLOW_STALE: %q", msg)
	}
	noData := &fastvuln.Report{Database: fresh, Results: []fastvuln.Result{{Ecosystem: "PyPI", Reason: fastvuln.ReasonNoDatabase}}}
	if msg := judge(noData, "PyPI", &warn); !strings.Contains(msg, "no PyPI data") {
		t.Fatalf("no ecosystem data not refused: %q", msg)
	}
	t.Setenv("FASTVULN_FATAL_SEVERITY", "hgih")
	if msg := judge(rep(fresh), "npm", &warn); !strings.Contains(msg, "FASTVULN_FATAL_SEVERITY") {
		t.Fatalf("a typo must refuse, not weaken the policy: %q", msg)
	}
}

func TestJudgeReportsFeedFindingWithMissingOSV(t *testing.T) {
	t.Setenv("FASTVULN_FATAL_SEVERITY", "none")
	for _, tc := range []struct {
		status localdb.Freshness
		want   string
	}{
		{localdb.Fresh, "no PyPI data"},
		{localdb.Missing, "no local database"},
	} {
		t.Run(string(tc.status), func(t *testing.T) {
			rep := &fastvuln.Report{
				Database: fastvuln.Database{Status: tc.status},
				Results: []fastvuln.Result{{
					Ecosystem: "PyPI", Name: "fixture", Version: "1.0",
					Verdict: fastvuln.VerdictVulnerable, Reason: fastvuln.ReasonNoDatabase, OSVUnavailable: true,
					Findings: []fastvuln.Finding{{
						IDs: []string{fastvuln.AikidoFindingID}, Kind: vulndb.KindMalware, Source: fastvuln.AikidoName,
					}},
				}},
			}
			var warn bytes.Buffer
			msg := judge(rep, "PyPI", &warn)
			if !strings.Contains(msg, tc.want) || !strings.Contains(msg, fastvuln.AikidoFindingID) ||
				strings.Index(msg, fastvuln.AikidoFindingID) > strings.Index(msg, tc.want) {
				t.Fatalf("want feed finding followed by missing OSV refusal, got %q", msg)
			}
		})
	}
}

func TestSubcommand(t *testing.T) {
	sub, rest := subcommand([]string{"--registry", "https://r", "-g", "install", "x"}, npmValueFlags)
	if sub != "install" || !slices.Equal(rest, []string{"x"}) {
		t.Fatalf("%q %q", sub, rest)
	}
	if sub, _ := subcommand([]string{"--", "install"}, nil); sub != "" {
		t.Fatalf("after --: %q", sub)
	}
	if got := positional([]string{"a", "--tag", "next", "-D", "b", "--", "-c"}, npmValueFlags); !slices.Equal(got, []string{"a", "b", "-c"}) {
		t.Fatalf("positional %q", got)
	}
}

func TestRealToolSkipsSelf(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	first, second := t.TempDir(), t.TempDir()
	if err := os.Symlink(self, filepath.Join(first, "npm")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(second, "npm"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", first+string(os.PathListSeparator)+second)
	got, err := realTool("npm")
	if err != nil || got != filepath.Join(second, "npm") {
		t.Fatalf("realTool = %q, %v", got, err)
	}
}
