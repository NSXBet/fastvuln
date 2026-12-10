package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

const scanFixtures = "../../../../packages/fastvuln/lockfile/testdata/tree"

func TestStandaloneCommandsRejectStaleOSVDespiteHookOverride(t *testing.T) {
	t.Setenv("FASTVULN_ALLOW_STALE", "1")
	t.Setenv("FASTVULN_SYNC", "0")
	root := cacheRoot(t, time.Now().Add(-3*time.Hour))
	lock := filepath.Join(t.TempDir(), "package-lock.json")
	if err := os.WriteFile(lock, []byte(`{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := check([]string{"--cache-dir", root, "npm", "lodash", "4.17.21"}, nil, io.Discard, io.Discard); code != fastvuln.ExitNoAnswer {
		t.Errorf("stale check exit %d", code)
	}
	if code := scan([]string{"--cache-dir", root, lock}, io.Discard, io.Discard); code != fastvuln.ExitNoAnswer {
		t.Errorf("stale scan exit %d", code)
	}
}

func TestScanCommand(t *testing.T) {
	root := cacheRoot(t, time.Now().Add(-time.Hour))

	var out, errOut bytes.Buffer
	if code := scan([]string{"--cache-dir", root, scanFixtures}, &out, &errOut); code != fastvuln.ExitFindings {
		t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out.String(), errOut.String())
	}
	text := out.String()
	for _, want := range []string{
		"npm evil@1.0.0: vulnerable",
		"malware critical MAL-2026-1, GHSA-evil",
		"in web/package-lock.json",
		"npm lodash@4.17.20: vulnerable",
		"in tool/bun.lock, web/package-lock.json",
		"(no database)", // PyPI is not in the test database
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "left-pad") {
		t.Errorf("clean packages listed:\n%s", text)
	}
	if !strings.Contains(errOut.String(), "scanned 4 packages from 3 lockfiles: 2 vulnerable (1 malware), 1 unknown") ||
		!strings.Contains(errOut.String(), "skipped py/requirements.txt: flask>=2.0 (not pinned)") {
		t.Errorf("stderr:\n%s", errOut.String())
	}

	out.Reset()
	if code := scan([]string{"--cache-dir", root, "--json", scanFixtures}, &out, &errOut); code != fastvuln.ExitFindings {
		t.Fatalf("json exit %d", code)
	}
	checkOutputSchema(t, out.Bytes())
	var rep fastvuln.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.SchemaVersion != 1 || rep.Summary.Queries != 4 {
		t.Fatalf("json report %+v %v", rep.Summary, err)
	}

	if code := scan([]string{"--cache-dir", root, t.TempDir()}, &out, &errOut); code != fastvuln.ExitNoAnswer {
		t.Fatalf("no lockfiles: exit %d", code)
	}
}

// A malformed lockfile does not hide the others: they are checked, it is
// listed in the JSON as skipped, and the scan exits 2 (part of the tree went
// unchecked) unless something was found.
func TestScanBrokenLockfile(t *testing.T) {
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	tree := t.TempDir()
	if err := os.CopyFS(tree, os.DirFS(scanFixtures)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "py", "poetry.lock"), []byte("[[package\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := scan([]string{"--cache-dir", root, "--json", tree}, &out, &errOut); code != fastvuln.ExitFindings {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	checkOutputSchema(t, out.Bytes())
	var rep fastvuln.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	unreadable := 0
	for _, s := range rep.Skipped {
		if s.Reason == fastvuln.SkipUnreadable && s.Source == "py/poetry.lock" {
			unreadable++
		}
	}
	if unreadable != 1 || rep.Summary.Queries != 4 {
		t.Fatalf("skipped %+v, queries %d", rep.Skipped, rep.Summary.Queries)
	}
	// Without the findings, the unreadable lockfile is no answer.
	rep.Summary.Vulnerable = 0
	if rep.ExitCode() != fastvuln.ExitNoAnswer {
		t.Fatalf("unreadable lockfile, no finding: exit %d", rep.ExitCode())
	}
}

func TestScanSymlinkLockfile(t *testing.T) {
	cache := cacheRoot(t, time.Now().Add(-time.Hour))
	tree := t.TempDir()
	writeNPMLock(t, filepath.Join(tree, "other", "package-lock.json"), "4.17.21")
	linked := filepath.Join(tree, "package-lock.json")
	if err := os.Symlink("missing", linked); err != nil {
		t.Skipf("cannot create symlinks: %v", err)
	}
	for _, path := range []string{tree, linked} {
		var out, errOut bytes.Buffer
		if code := scan([]string{"--cache-dir", cache, "--strict", "--json", path}, &out, &errOut); code != fastvuln.ExitNoAnswer {
			t.Fatalf("%s: exit %d: %s", path, code, errOut.String())
		}
		var rep fastvuln.Report
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if len(rep.Skipped) != 1 || rep.Skipped[0].Reason != fastvuln.SkipUnreadable ||
			rep.Skipped[0].Source != "package-lock.json" || !strings.Contains(rep.Skipped[0].Detail, "symlink") {
			t.Fatalf("%s: skipped %+v", path, rep.Skipped)
		}
	}
}

func TestScanExactLockfiles(t *testing.T) {
	cache := cacheRoot(t, time.Now().Add(-time.Hour))
	tree := t.TempDir()
	first := filepath.Join(tree, "first path", "package-lock.json")
	second := filepath.Join(tree, "second", "package-lock.json")
	writeNPMLock(t, first, "4.17.21")
	writeNPMLock(t, second, "4.17.20")
	writeNPMLock(t, filepath.Join(filepath.Dir(first), "npm-shrinkwrap.json"), "4.17.20")
	for _, tc := range []struct {
		paths []string
		want  int
	}{
		{[]string{first}, fastvuln.ExitClean},
		{[]string{first, second}, fastvuln.ExitFindings},
		{[]string{first, filepath.Join(tree, "missing", "package-lock.json")}, fastvuln.ExitNoAnswer},
		{[]string{first, filepath.Dir(second)}, fastvuln.ExitNoAnswer},
	} {
		var out, errOut bytes.Buffer
		args := []string{"--cache-dir", cache, "--strict"}
		for _, path := range tc.paths {
			args = append(args, "--lockfile", path)
		}
		if code := scan(args, &out, &errOut); code != tc.want {
			t.Fatalf("%v: exit %d, want %d: %s", tc.paths, code, tc.want, errOut.String())
		}
		if tc.want == fastvuln.ExitFindings && !strings.Contains(out.String(), filepath.ToSlash(second)) {
			t.Fatalf("finding is missing its full path: %s", out.String())
		}
	}
}

func writeNPMLock(t *testing.T, path, version string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"` + version + `"}}}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
