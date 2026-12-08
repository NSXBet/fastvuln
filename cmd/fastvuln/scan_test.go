package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const scanFixtures = "testdata/scan"

func TestExtractLockfiles(t *testing.T) {
	pkgs, lockfiles, skipped, err := extractLockfiles(context.Background(), scanFixtures)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"py/requirements.txt", "tool/bun.lock", "web/package-lock.json"}; !reflect.DeepEqual(lockfiles, want) {
		t.Fatalf("lockfiles %v, want %v (node_modules must be skipped)", lockfiles, want)
	}
	got := scanQueries(pkgs)
	want := []checkQuery{
		{"PyPI", "django", "4.2.0"},
		{"npm", "evil", "1.0.0"},
		{"npm", "left-pad", "1.3.0"},
		{"npm", "lodash", "4.17.20"},
	}
	// Name normalization is the extractor's: compare case-insensitively.
	if len(got) != len(want) {
		t.Fatalf("queries %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].Ecosystem != want[i].Ecosystem || !strings.EqualFold(got[i].Name, want[i].Name) || got[i].Version != want[i].Version {
			t.Fatalf("query %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "flask>=2.0") {
		t.Fatalf("skipped %v, want the unpinned flask requirement", skipped)
	}
}

func TestScanCommand(t *testing.T) {
	db := checkDB(t, time.Now().Add(-time.Hour))
	root := filepath.Dir(db.Dir)

	var out, errOut bytes.Buffer
	if code := scan([]string{"--cache-dir", root, scanFixtures}, &out, &errOut); code != exitFindings {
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
	if code := scan([]string{"--cache-dir", root, "--json", scanFixtures}, &out, &errOut); code != exitFindings {
		t.Fatalf("json exit %d", code)
	}
	var rep checkReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.SchemaVersion != 1 || rep.Summary.Queries != 4 {
		t.Fatalf("json report %+v %v", rep.Summary, err)
	}

	if code := scan([]string{"--cache-dir", root, t.TempDir()}, &out, &errOut); code != exitNoAnswer {
		t.Fatalf("no lockfiles: exit %d", code)
	}
}
