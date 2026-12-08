package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// cacheRoot returns a cache root holding testdata/check.bundle as the
// default database, verified at verifiedAt. The bundle is the SDK test
// fixture CheckBundle, kept in step by a test there (internal/fixture).
// The report's logic is tested in the fastvuln package; these tests cover
// flags, input and output.
func cacheRoot(t *testing.T, verifiedAt time.Time) string {
	t.Helper()
	root := t.TempDir()
	db, err := localdb.Open(root, fastvuln.DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	st := localdb.State{Origin: "test", VerifiedAt: verifiedAt, CheckedAt: verifiedAt}
	bundle, err := os.ReadFile("testdata/check.bundle")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Install(bundle, st, "5ba5"); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestCheckCommand(t *testing.T) {
	root := cacheRoot(t, time.Now().Add(-time.Hour))

	var out, errOut bytes.Buffer
	in := strings.NewReader(`[{"ecosystem":"npm","name":"evil","version":"1.0.0"},{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]`)
	if code := check([]string{"--cache-dir", root, "--stdin"}, in, &out, &errOut); code != fastvuln.ExitFindings {
		t.Fatalf("exit %d, stderr %s", code, errOut.String())
	}
	var rep fastvuln.Report
	checkOutputSchema(t, out.Bytes())
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out.String())
	}
	if rep.Summary.Vulnerable != 1 || rep.Summary.Malware != 1 || rep.Results[0].Findings[0].Kind != vulndb.KindMalware {
		t.Fatalf("report %+v", rep)
	}

	out.Reset()
	if code := check([]string{"--cache-dir", root, "npm", "lodash", "4.17.20"}, nil, &out, &errOut); code != fastvuln.ExitFindings {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out.String(), "npm lodash@4.17.20: vulnerable") || !strings.Contains(out.String(), "vuln critical GHSA-35jh (aka CVE-2021-23337)") {
		t.Fatalf("text output:\n%s", out.String())
	}

	errOut.Reset()
	if code := check([]string{"--cache-dir", t.TempDir(), "npm", "lodash", "4.17.21"}, nil, &out, &errOut); code != fastvuln.ExitNoAnswer || !strings.Contains(errOut.String(), "fastvuln sync") {
		t.Fatalf("missing database: exit %d, stderr %q", code, errOut.String())
	}
	if code := check([]string{"npm"}, nil, &out, &errOut); code != fastvuln.ExitNoAnswer {
		t.Fatalf("bad usage exit %d", code)
	}
	if code := check([]string{"--cache-dir", root, "--stdin"}, strings.NewReader("not json"), &out, &errOut); code != fastvuln.ExitNoAnswer {
		t.Fatalf("bad stdin exit %d", code)
	}
}

// A batch with a typo, a missing field or trailing data is refused (exit 2),
// never answered as clean.
func TestCheckStdinValidation(t *testing.T) {
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	for _, in := range []string{
		`[{"ecosystem":"npm"}]`,
		`[{"package":"lodash","ecosystem":"npm","name":"lodash","version":"4.17.21"}]`,
		`null`,
		`[] garbage`,
		`{"ecosystem":"npm","name":"lodash","version":"4.17.21"}`,
	} {
		var out, errOut bytes.Buffer
		if code := check([]string{"--cache-dir", root, "--stdin"}, strings.NewReader(in), &out, &errOut); code != fastvuln.ExitNoAnswer || out.Len() != 0 {
			t.Errorf("%s: exit %d stdout %q", in, code, out.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := check([]string{"--cache-dir", root, "--stdin"}, strings.NewReader(`[{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]`+"\n"), &out, &errOut); code != fastvuln.ExitClean {
		t.Fatalf("valid batch: exit %d %s", code, errOut.String())
	}
	if code := check([]string{"--cache-dir", root, "--stdin"}, strings.NewReader(`[]`), &out, &errOut); code != fastvuln.ExitClean {
		t.Fatalf("empty batch: exit %d %s", code, errOut.String())
	}
}

func TestCheckHelpAndFlagOrder(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := check([]string{"-h"}, nil, &out, &errOut); code != 0 {
		t.Fatalf("-h exit %d", code)
	}
	errOut.Reset()
	if code := check([]string{"npm", "lodash", "4.17.20", "--json"}, nil, &out, &errOut); code != fastvuln.ExitNoAnswer || !strings.Contains(errOut.String(), "flags go before the arguments") {
		t.Fatalf("flag after args: exit %d %q", code, errOut.String())
	}
}

// --sync refreshes before checking; a sync that fails is reported in the
// report, and the check still answers from the installed database.
func TestCheckSyncFirst(t *testing.T) {
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	var out, errOut bytes.Buffer
	args := []string{"--cache-dir", root, "--sync", "--sync-timeout", "5s", "--oci", "127.0.0.1:1/none/bundle:current", "--json", "npm", "lodash", "4.17.21"}
	if code := check(args, nil, &out, &errOut); code != fastvuln.ExitClean {
		t.Fatalf("exit %d, stderr %s", code, errOut.String())
	}
	checkOutputSchema(t, out.Bytes())
	var rep fastvuln.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Sync == nil || rep.Sync.Error == "" || rep.Sync.Outcome != "" || !strings.Contains(errOut.String(), "sync failed") {
		t.Fatalf("sync report %+v, stderr %q", rep.Sync, errOut.String())
	}
	if rep.Database.CheckedAt == nil {
		t.Fatalf("database has no checked_at: %+v", rep.Database)
	}

	out.Reset()
	if code := check([]string{"--cache-dir", root, "npm", "lodash", "4.17.21"}, nil, &out, &errOut); code != fastvuln.ExitClean || strings.Contains(out.String(), "sync") {
		t.Fatalf("without --sync: exit %d, %s", code, out.String())
	}
}
