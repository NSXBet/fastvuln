package main

import (
	"bytes"
	"context"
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

	plan, err := planNpm(npm, []string{"install", "lodash@4.17.20"})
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

func TestWrapNpmLockfileFastPath(t *testing.T) {
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	npm := fakeNpm(t, "")
	t.Chdir(t.TempDir())
	if err := os.WriteFile("package.json", []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("package-lock.json", []byte(lockJSON(map[string]string{"lodash": "4.17.21"})), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"ci"}, {"install"}, {"--loglevel", "warn", "i"}} {
		plan, err := planNpm(npm, args)
		if err != nil || plan == nil || plan.lockfile == "" {
			t.Fatalf("%v: plan %+v, %v: want the lockfile", args, plan, err)
		}
		var stderr bytes.Buffer
		l := &cmdLog{}
		if code := checkInstall(l, plan, &stderr); code != 0 {
			t.Fatalf("%v: exit %d, stderr %s", args, code, stderr.String())
		}
	}
	// A package.json newer than the lockfile: npm would relock.
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes("package.json", future, future); err != nil {
		t.Fatal(err)
	}
	if plan, _ := planNpm(npm, []string{"install"}); plan == nil || plan.resolve == nil {
		t.Fatalf("plan %+v: want a resolution", plan)
	}
	for _, args := range [][]string{{"run", "build"}, {"--version"}, {"view", "install"}, {"exec", "--", "install"}} {
		if plan, _ := planNpm(npm, args); plan != nil {
			t.Fatalf("%v: installs nothing, got plan %+v", args, plan)
		}
	}
}

func TestWrapUvPlans(t *testing.T) {
	project := t.TempDir()
	t.Chdir(project)
	if p, _ := planUv("uv", []string{"sync"}); p != nil {
		t.Fatalf("no pyproject.toml: plan %+v", p)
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
	for _, args := range [][]string{{"sync"}, {"run", "pytest"}, {"--directory", project, "sync", "--frozen"}} {
		if p, _ := planUv("uv", args); p == nil || p.lockfile != filepath.Join(project, "uv.lock") {
			t.Fatalf("%v: plan %+v, want the lockfile", args, p)
		}
	}
	if p, _ := planUv("uv", []string{"add", "httpx"}); p == nil || p.resolve == nil {
		t.Fatalf("add: plan %+v, want a resolution", p)
	}
	for _, args := range [][]string{{"lock"}, {"run", "--no-sync", "x"}, {"add", "--frozen", "x"}, {"pip", "list"}, {"pip", "install", "--dry-run", "x"}, {"--version"}} {
		if p, _ := planUv("uv", args); p != nil {
			t.Fatalf("%v: installs nothing, got plan %+v", args, p)
		}
	}
	if p, _ := planUv("uv", []string{"pip", "install", "-r", "req.txt"}); p == nil || p.resolve == nil {
		t.Fatalf("uv pip install: plan %+v", p)
	}
}

func TestUvDryRunOutput(t *testing.T) {
	out := "Resolved 3 packages in 2ms\nWould download 1 package\nWould install 3 packages\n + idna==3.10\n + my-pkg @ file:///src/my-pkg\n + urllib3==1.24.1\n"
	matches := uvWouldInstall.FindAllStringSubmatch(out, -1)
	got := make([]string, 0, len(matches))
	for _, m := range matches {
		got = append(got, m[1]+"@"+m[2])
	}
	if want := []string{"idna@3.10", "urllib3@1.24.1"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPipReportQueries(t *testing.T) {
	report := `{"version":"1","install":[
	  {"is_direct":false,"download_info":{"url":"https://files/x.whl","archive_info":{}},"metadata":{"name":"PyYAML","version":"5.3"}},
	  {"is_direct":true,"download_info":{"url":"file:///src","dir_info":{}},"metadata":{"name":"local","version":"0.1"}},
	  {"is_direct":false,"download_info":{"url":"git+https://x","vcs_info":{"vcs":"git"}},"metadata":{"name":"fromgit","version":"1.0"}}]}`
	qs, err := pipReportQueries([]byte(report))
	if err != nil {
		t.Fatal(err)
	}
	if len(qs) != 1 || qs[0] != (fastvuln.Query{Ecosystem: "PyPI", Name: "PyYAML", Version: "5.3"}) {
		t.Fatalf("queries %+v", qs)
	}
	if p, _ := planPip("pip", []string{"--python", "/x", "install", "-r", "r.txt"}); p == nil || p.ecosystem != "PyPI" {
		t.Fatalf("pip install: plan %+v", p)
	}
	for _, args := range [][]string{{"list"}, {"install", "--dry-run", "x"}, {"download", "x"}} {
		if p, _ := planPip("pip", args); p != nil {
			t.Fatalf("%v: plan %+v", args, p)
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
