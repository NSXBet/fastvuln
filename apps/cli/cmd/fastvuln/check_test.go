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

// Every check is recorded (counts and ids, no package names); stats sums
// them per trigger and status shows the two clocks.
func TestMetricsStatsStatus(t *testing.T) {
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	var out, errOut bytes.Buffer
	check([]string{"--cache-dir", root, "npm", "evil", "1.0.0"}, nil, &out, &errOut)
	check([]string{"--cache-dir", root, "--trigger", "install:bun", "npm", "lodash", "4.17.21"}, nil, &out, &errOut)

	log, err := os.ReadFile(root + "/" + fastvuln.DefaultName + "/events.jsonl")
	if err != nil || strings.Contains(string(log), "lodash") || strings.Contains(string(log), "evil") {
		t.Fatalf("log %v names a package:\n%s", err, log)
	}

	out.Reset()
	if code := stats([]string{"--cache-dir", root, "--json"}, &out, &errOut); code != 0 {
		t.Fatalf("stats exit %d: %s", code, errOut.String())
	}
	var sum Summary
	if err := json.Unmarshal(out.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if len(sum.Checks) != 2 || sum.Checks[0].Trigger != "cli" || sum.Checks[0].Exit[1] != 1 || sum.Checks[1].Trigger != "install:bun" || sum.Checks[1].Exit[0] != 1 || sum.Advisories["MAL-2026-1"] != 1 {
		t.Fatalf("summary %+v", sum)
	}

	out.Reset()
	if code := status([]string{"--cache-dir", root}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "verified by the publisher") || !strings.Contains(out.String(), "last reached the stream") {
		t.Fatalf("status exit %d:\n%s", code, out.String())
	}
	if code := status([]string{"--cache-dir", t.TempDir()}, &out, &errOut); code != fastvuln.ExitNoAnswer {
		t.Fatalf("status without a database: exit %d", code)
	}
}

// check --serve answers one report per line: a hello for no queries, one per
// request, an error line for a malformed one; one event for the session.
func TestCheckServe(t *testing.T) {
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	in := strings.NewReader(`[{"ecosystem":"npm","name":"evil","version":"1.0.0"}]` + "\n" + "nope\n" + "\n" + `[{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]`)
	var out, errOut bytes.Buffer
	if code := check([]string{"--cache-dir", root, "--serve", "--trigger", "install:pnpm"}, in, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("%d lines:\n%s", len(lines), out.String())
	}
	for _, i := range []int{0, 1, 3, 4} {
		checkOutputSchema(t, []byte(lines[i]))
	}
	var hello, evil, empty, clean fastvuln.Report
	for i, r := range []*fastvuln.Report{&hello, &evil, nil, &empty, &clean} {
		if r != nil {
			if err := json.Unmarshal([]byte(lines[i]), r); err != nil {
				t.Fatal(err)
			}
		}
	}
	if hello.Database.Status != localdb.Fresh || len(hello.Results) != 0 || evil.Summary.Malware != 1 || clean.Summary.Vulnerable != 0 || len(clean.Results) != 1 || len(empty.Results) != 0 {
		t.Fatalf("reports: %+v %+v %+v", hello, evil, clean)
	}
	if !strings.Contains(lines[2], `"error"`) {
		t.Fatalf("malformed line answered %s", lines[2])
	}
	var sum bytes.Buffer
	stats([]string{"--cache-dir", root, "--json"}, &sum, &errOut)
	if !strings.Contains(sum.String(), `"trigger": "install:pnpm"`) || !strings.Contains(sum.String(), `"queries": 2`) {
		t.Fatalf("session event:\n%s", sum.String())
	}
}
