package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln"
	"github.com/NSXBet/fastvuln/internal/schematest"
)

const scanFixtures = "../../lockfile/testdata/tree"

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
	schematest.CheckOutput(t, out.Bytes())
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
	schematest.CheckOutput(t, out.Bytes())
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
