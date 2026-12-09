package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

func writeTestPolicy(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func installTestPolicy(t *testing.T, path string) {
	t.Helper()
	writeTestPolicy(t, path, fmt.Sprintf(`
[[exceptions]]
id = "GHSA-35jh"
ecosystem = "npm"
package = "lodash"
version = "3.0.0"
reason = "Scoped acceptance"
expires = %q
added_by = "Reviewer"

[[exceptions]]
id = "GHSA-old"
reason = "Old exception"
expires = "2000-01-01"
`, time.Now().UTC().AddDate(0, 0, 10).Format(time.DateOnly)))
}

func TestPolicyListAndCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.toml")
	installTestPolicy(t, path)
	var out, stderr bytes.Buffer
	if code := policy([]string{"check", "--json", "--policy", path}, &out, &stderr); code != 0 || !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("policy check: exit %d, %s%s", code, out.String(), stderr.String())
	}
	out.Reset()
	if code := policy([]string{"list", "--json", "--policy", path}, &out, &stderr); code != 0 {
		t.Fatalf("policy list: exit %d, %s", code, stderr.String())
	}
	var list struct {
		Exceptions []struct {
			fastvuln.PolicyException
			Status   string `json:"status"`
			DaysLeft int    `json:"days_left"`
		} `json:"exceptions"`
	}
	if err := json.Unmarshal(out.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Exceptions) != 2 || list.Exceptions[0].Status != "active" ||
		list.Exceptions[0].DaysLeft < 9 || list.Exceptions[0].AddedBy != "Reviewer" ||
		list.Exceptions[1].Status != "expired" || list.Exceptions[1].DaysLeft >= 0 {
		t.Fatalf("policy list: %+v", list)
	}
}

func TestPolicyReportVersions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.toml")
	installTestPolicy(t, path)
	now := time.Now()
	root := cacheRoot(t, now.Add(-time.Hour))
	query := []string{"npm", "lodash", "3.0.0"}
	var out, stderr bytes.Buffer
	if code := check(append([]string{"--cache-dir", root, "--json", "--policy", path}, query...), nil, &out, &stderr); code != 0 {
		t.Fatalf("check v1: exit %d, %s", code, stderr.String())
	}
	checkOutputSchema(t, out.Bytes())
	for _, want := range []string{`suppressed "GHSA-35jh"`, `expired exception "GHSA-old"`, `scope ecosystem="npm" package="lodash" version="3.0.0"`, `"Scoped acceptance" from ` + fmt.Sprintf("%q", path)} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("v1 stderr lacks %q: %s", want, stderr.String())
		}
	}
	audit := strings.SplitN(stderr.String(), "\n", 2)[0]
	out.Reset()
	stderr.Reset()
	if code := check(append([]string{"--cache-dir", root, "--policy", path}, query...), nil, &out, &stderr); code != 0 ||
		!strings.Contains(out.String(), audit) || !strings.Contains(stderr.String(), audit) {
		t.Fatalf("text audit: exit %d, stdout %q, stderr %q", code, out.String(), stderr.String())
	}
	out.Reset()
	stderr.Reset()
	if code := check(append([]string{"--cache-dir", root, "--schema-version", "2", "--policy", path}, query...), nil, &out, &stderr); code != 0 {
		t.Fatalf("check v2: exit %d, %s", code, stderr.String())
	}
	schema, err := loadSchema("check-output.v2.json")
	validateOutputSchema(t, schema, err, out.Bytes())
	var rep fastvuln.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.SchemaVersion != fastvuln.PolicySchemaVersion || rep.ExitCode() != fastvuln.ExitClean ||
		rep.Summary.Suppressed != 1 || len(rep.Suppressed) != 1 || len(rep.ExpiredPolicy) != 1 ||
		rep.Suppressed[0].Exception.Reason != "Scoped acceptance" || rep.ExpiredPolicy[0].ID != "GHSA-old" {
		t.Fatalf("unexpected v2 report: %+v", rep)
	}
	if !strings.Contains(stderr.String(), audit) {
		t.Fatalf("v2 stderr lacks suppression notice: %s", stderr.String())
	}

	for _, version := range []string{"1", "2"} {
		out.Reset()
		stderr.Reset()
		in := strings.NewReader(`[{"ecosystem":"npm","name":"lodash","version":"3.0.0"}]` + "\n")
		if code := check([]string{"--cache-dir", root, "--serve", "--schema-version", version, "--policy", path}, in, &out, &stderr); code != 0 {
			t.Fatalf("serve v%s: exit %d, %s", version, code, stderr.String())
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != 2 {
			t.Fatalf("serve v%s: expected two lines, got %s", version, out.String())
		}
		for _, line := range lines {
			if version == "1" {
				checkOutputSchema(t, []byte(line))
			} else {
				validateOutputSchema(t, schema, err, []byte(line))
			}
		}
		if !strings.Contains(lines[1], `"verdict":"not_vulnerable"`) {
			t.Fatalf("serve v%s ignored policy: %s", version, lines[1])
		}
	}
}

func TestTrustedPolicySelection(t *testing.T) {
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	project := t.TempDir()
	t.Chdir(project)
	accept := fmt.Sprintf("[[exceptions]]\nid = \"GHSA-35jh\"\nreason = \"Reviewed example\"\nexpires = %q\n", time.Now().UTC().AddDate(0, 0, 10).Format(time.DateOnly))
	writeTestPolicy(t, ".fastvuln.toml", accept)
	const lockfile = `{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"lodash":"3.0.0"}},"node_modules/lodash":{"version":"3.0.0"}}}`
	writeTestPolicy(t, "package-lock.json", lockfile)
	trusted := filepath.Join(t.TempDir(), "policy.toml")
	writeTestPolicy(t, trusted, "# no exceptions\n")
	for _, tc := range []struct {
		name string
		args []string
		env  string
	}{
		{"skip checkout policy", []string{"--no-project-policy"}, ""},
		{"trusted file only", []string{"--policy", trusted}, ""},
		{"environment cannot replace policy", nil, filepath.Join(project, ".fastvuln.toml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := "package-lock.json"
			if tc.env != "" {
				clean := t.TempDir()
				writeTestPolicy(t, filepath.Join(clean, "package-lock.json"), lockfile)
				t.Chdir(clean)
			}
			t.Setenv("FASTVULN_POLICY", tc.env)
			args := append([]string{"--cache-dir", root, "--json"}, tc.args...)
			var out, stderr bytes.Buffer
			for _, code := range []int{
				check(append(append([]string{}, args...), "npm", "lodash", "3.0.0"), nil, &out, &stderr),
				scan(append(args, path), &out, &stderr),
			} {
				if code != fastvuln.ExitFindings {
					t.Fatalf("exit %d, want findings\n%s\n%s", code, out.String(), stderr.String())
				}
			}
		})
	}
}

func TestScanPolicyUsesLockfileProject(t *testing.T) {
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	project := t.TempDir()
	lockfile := filepath.Join(project, "package-lock.json")
	b, err := os.ReadFile(filepath.Join(scanFixtures, "web", "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockfile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestPolicy(t, filepath.Join(project, ".fastvuln.toml"), fmt.Sprintf(`
[[exceptions]]
id = "MAL-2026-1"
ecosystem = "npm"
package = "evil"
version = "1.0.0"
reason = "Reviewed test advisory"
expires = %q
`, time.Now().UTC().AddDate(0, 0, 10).Format(time.DateOnly)))
	var out, stderr bytes.Buffer
	if code := scan([]string{"--cache-dir", root, "--schema-version", "2", lockfile}, &out, &stderr); code != fastvuln.ExitFindings {
		t.Fatalf("scan: exit %d, %s", code, stderr.String())
	}
	schema, err := loadSchema("check-output.v2.json")
	validateOutputSchema(t, schema, err, out.Bytes())
	var rep fastvuln.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Malware != 0 || rep.Summary.Suppressed != 1 ||
		len(rep.Suppressed) != 1 || rep.Suppressed[0].Exception.ID != "MAL-2026-1" {
		t.Fatalf("scan missed scoped project policy: %+v", rep)
	}
}

func TestScanExactLockfilePolicy(t *testing.T) {
	t.Setenv("FASTVULN_SYNC", "0")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	caller := t.TempDir()
	t.Chdir(caller)
	installTestPolicy(t, filepath.Join(caller, ".fastvuln.toml"))
	project := t.TempDir()
	// A worktree's .git file marks the root without creating a Git index.
	writeTestPolicy(t, filepath.Join(project, ".git"), "gitdir: unused\n")
	nested := filepath.Join(project, "app")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	lockfile := filepath.Join(nested, "package-lock.json")
	lock := lockJSON(map[string]string{"lodash": "3.0.0"})
	writeTestPolicy(t, lockfile, lock)
	otherLockfile := filepath.Join(t.TempDir(), "package-lock.json")
	writeTestPolicy(t, otherLockfile, lock)
	assertScan := func(want int, flags ...string) {
		t.Helper()
		var out, stderr bytes.Buffer
		args := []string{"--cache-dir", root, "--schema-version", "2", "--lockfile", lockfile}
		if code := scan(append(args, flags...), &out, &stderr); code != want {
			t.Errorf("scan %q: exit %d, want %d: %s", flags, code, want, &stderr)
		}
	}
	assertScan(fastvuln.ExitFindings)
	trusted := filepath.Join(project, ".fastvuln.toml")
	installTestPolicy(t, trusted)
	assertScan(fastvuln.ExitClean)
	sibling := filepath.Join(project, "package-lock.json")
	writeTestPolicy(t, sibling, lock)
	assertScan(fastvuln.ExitClean, "--lockfile", sibling)
	assertScan(fastvuln.ExitFindings, "--lockfile", otherLockfile)
	assertScan(fastvuln.ExitClean, "--lockfile", otherLockfile, "--policy", trusted)
}

func TestMalformedPolicyNoAnswer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.toml")
	writeTestPolicy(t, path, "[[exceptions\n")
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	for _, tc := range []struct {
		name string
		run  func(stdout, stderr *bytes.Buffer) int
	}{
		{"policy check", func(out, err *bytes.Buffer) int {
			return policy([]string{"check", "--json", "--policy", path}, out, err)
		}},
		{"policy list", func(out, err *bytes.Buffer) int {
			return policy([]string{"list", "--json", "--policy", path}, out, err)
		}},
		{"check", func(out, err *bytes.Buffer) int {
			return check([]string{"--cache-dir", root, "--json", "--policy", path, "npm", "evil", "1.0.0"}, nil, out, err)
		}},
		{"serve", func(out, err *bytes.Buffer) int {
			return check([]string{"--cache-dir", root, "--serve", "--policy", path}, strings.NewReader("[]\n"), out, err)
		}},
		{"scan", func(out, err *bytes.Buffer) int {
			return scan([]string{"--cache-dir", root, "--json", "--policy", path, scanFixtures}, out, err)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			if code := tc.run(&out, &stderr); code != fastvuln.ExitNoAnswer || out.Len() != 0 || !strings.Contains(stderr.String(), path) {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), stderr.String())
			}
		})
	}
}

func TestUnsafeExplicitPolicyNoAnswer(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.toml")
	writeTestPolicy(t, big, "#"+strings.Repeat("x", 64<<10))
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	assertRejected := func(t *testing.T, path, detail string) {
		t.Helper()
		var out, stderr bytes.Buffer
		code := check([]string{"--cache-dir", root, "--json", "--policy", path, "npm", "lodash", "3.0.0"}, nil, &out, &stderr)
		if code != fastvuln.ExitNoAnswer || out.Len() != 0 || !strings.Contains(stderr.String(), detail) {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), stderr.String())
		}
	}
	t.Run("size", func(t *testing.T) { assertRejected(t, big, "exceeds 65536 bytes") })
	t.Run("directory", func(t *testing.T) { assertRejected(t, dir, "regular file") })
	t.Run("empty option", func(t *testing.T) { assertRejected(t, "", "policy path must not be empty") })
	t.Run("symlink", func(t *testing.T) {
		target, link := filepath.Join(dir, "valid.toml"), filepath.Join(dir, "link.toml")
		writeTestPolicy(t, target, "# no exceptions\n")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("cannot create symlink: %v", err)
		}
		assertRejected(t, link, link)
	})
}

func TestWrapperUsesSDKPolicy(t *testing.T) {
	t.Setenv("FASTVULN_CACHE_DIR", cacheRoot(t, time.Now().Add(-time.Hour)))
	t.Chdir(t.TempDir())
	installTestPolicy(t, ".fastvuln.toml")
	t.Setenv("FASTVULN_SYNC", "0")
	t.Setenv("FASTVULN_FATAL_SEVERITY", "high")
	var stderr bytes.Buffer
	rep, _, err := installCheck(context.Background(), &cmdLog{}, []fastvuln.Query{
		{Ecosystem: "npm", Name: "lodash", Version: "3.0.0"},
	}, "", &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if msg := judge(rep, "npm", &stderr); msg != "" || rep.Summary.Suppressed != 1 {
		t.Fatalf("wrapper did not honor exception: %q, %+v", msg, rep)
	}
	if log := stderr.String(); strings.Count(log, `suppressed "GHSA-35jh"`) != 1 ||
		!strings.Contains(log, `scope ecosystem="npm" package="lodash" version="3.0.0"`) ||
		!strings.Contains(log, `"Scoped acceptance" from `) || !strings.Contains(log, ".fastvuln.toml") {
		t.Fatalf("wrapper did not report the applied suppression: %q", log)
	}
}

func TestShimPolicyReplacesCheckoutPolicy(t *testing.T) {
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	t.Chdir(t.TempDir())
	installTestPolicy(t, ".fastvuln.toml")
	t.Setenv("FASTVULN_POLICY", ".fastvuln.toml")
	dir := t.TempDir()
	shim := filepath.Join(dir, "npm")
	if err := os.WriteFile(shim, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	policy := filepath.Join(dir, ".fastvuln-policy.toml")
	writeTestPolicy(t, policy, "")
	path, err := shimPolicyFile(shim)
	if err != nil || path != policy {
		t.Fatalf("shim policy path = %q, %v", path, err)
	}
	if runtime.GOOS != "windows" {
		if fromPath, err := shimPolicyFile("npm"); err != nil || fromPath != policy {
			t.Fatalf("shim policy via PATH = %q, %v", fromPath, err)
		}
	}
	writeTestPolicy(t, "package-lock.json", lockJSON(map[string]string{"lodash": "3.0.0"}))
	plan := &installPlan{ecosystem: "npm", lockfile: "package-lock.json", policyFile: path}
	var stderr bytes.Buffer
	if code := checkInstall(&cmdLog{}, plan, &stderr); code != fastvuln.ExitFindings {
		t.Fatalf("empty explicit policy: exit %d: %s", code, stderr.String())
	}
	installTestPolicy(t, policy)
	stderr.Reset()
	if code := checkInstall(&cmdLog{}, plan, &stderr); code != 0 ||
		!strings.Contains(stderr.String(), fmt.Sprintf("from %q", policy)) {
		t.Fatalf("trusted explicit policy: exit %d: %s", code, stderr.String())
	}
}

func TestSuppressionNoticeReportsResidualUnknown(t *testing.T) {
	q := fastvuln.Query{Ecosystem: "npm", Name: "lodash", Version: "3.0.0"}
	rep := &fastvuln.Report{
		Results: []fastvuln.Result{{Ecosystem: q.Ecosystem, Name: q.Name, Version: q.Version,
			Verdict: fastvuln.VerdictUnknown, Reason: fastvuln.ReasonUnevaluableRange}},
		Summary:    fastvuln.Summary{Unknown: 1, Suppressed: 1},
		Suppressed: []fastvuln.SuppressedFinding{{Query: q, Exception: fastvuln.PolicyException{ID: "GHSA-35jh"}}},
	}
	var out bytes.Buffer
	writeSuppressed(&out, rep)
	if !strings.Contains(out.String(), "verdict remains unknown (unevaluable_range)") {
		t.Fatalf("missing residual uncertainty in notice: %q", out.String())
	}
}
