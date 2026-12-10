package fastvuln_test

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fixture"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/schematest"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

var updateGolden = flag.Bool("update", false, "rewrite golden files")

var c0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// checkDB opens a database at c0 holding fixture.CheckBundle, verified at
// verifiedAt; nil verifiedAt leaves it empty.
func checkDB(t *testing.T, verifiedAt *time.Time) *fastvuln.DB {
	t.Helper()
	root := t.TempDir()
	if verifiedAt != nil {
		local, err := localdb.Open(root, fastvuln.DefaultName)
		if err != nil {
			t.Fatal(err)
		}
		st := localdb.State{Origin: "test", VerifiedAt: *verifiedAt, CheckedAt: *verifiedAt}
		if err := local.Install(fixture.CheckBundle(c0.Add(-24*time.Hour)), st, "5ba5"); err != nil {
			t.Fatal(err)
		}
	}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: root, Now: func() time.Time { return c0 }})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

var goldenQueries = []fastvuln.Query{
	{Ecosystem: "npm", Name: "evil", Version: "1.0.0"},
	{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
	{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"},
	{Ecosystem: "npm", Name: "lodash", Version: "not a version"},
	{Ecosystem: "PyPI", Name: "django", Version: "4.2.0"},
	{Ecosystem: "Cargo", Name: "serde", Version: "1.0.0"},
}

func TestCheckGolden(t *testing.T) {
	verified := c0.Add(-time.Hour)
	rep, err := checkDB(t, &verified).Check(context.Background(), goldenQueries, fastvuln.CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if code := rep.ExitCode(); code != fastvuln.ExitFindings {
		t.Fatalf("exit %d, want %d", code, fastvuln.ExitFindings)
	}
	got, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	schematest.CheckOutput(t, got)
	golden := filepath.Join("testdata", "check-output.golden.json")
	if *updateGolden {
		if err := os.WriteFile(golden, append(got, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test -run TestCheckGolden -update)", err)
	}
	if string(bytes.TrimSpace(want)) != string(got) {
		t.Fatalf("output differs from %s:\n%s", golden, got)
	}
}

func TestCheckExitCodes(t *testing.T) {
	q := func(v string) fastvuln.Query { return fastvuln.Query{Ecosystem: "npm", Name: "lodash", Version: v} }
	vuln := []fastvuln.Query{q("4.17.20")}
	clean := []fastvuln.Query{q("4.17.21")}
	unknown := []fastvuln.Query{q("4.17.21"), q("garbage")}
	fresh := c0.Add(-time.Hour)
	stale := c0.Add(-72 * time.Hour)
	for _, tc := range []struct {
		name     string
		verified *time.Time // nil: no database
		queries  []fastvuln.Query
		strict   bool
		want     int
		status   localdb.Freshness
	}{
		{"fresh, clean", &fresh, clean, false, fastvuln.ExitClean, localdb.Fresh},
		{"fresh, finding", &fresh, vuln, false, fastvuln.ExitFindings, localdb.Fresh},
		{"stale, clean", &stale, clean, false, fastvuln.ExitNoAnswer, localdb.Stale},
		{"stale, finding still reported", &stale, vuln, false, fastvuln.ExitFindings, localdb.Stale},
		{"missing", nil, clean, false, fastvuln.ExitNoAnswer, localdb.Missing},
		{"unknown tolerated", &fresh, unknown, false, fastvuln.ExitClean, localdb.Fresh},
		{"ecosystem not in the database", &fresh, append(append([]fastvuln.Query(nil), clean...), fastvuln.Query{Ecosystem: "PyPI", Name: "flask", Version: "2.0.0"}), false, fastvuln.ExitNoAnswer, localdb.Fresh},
		{"unknown under strict", &fresh, unknown, true, fastvuln.ExitNoAnswer, localdb.Fresh},
		{"finding beats strict", &fresh, append(append([]fastvuln.Query(nil), unknown...), vuln...), true, fastvuln.ExitFindings, localdb.Fresh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := checkDB(t, tc.verified).Check(context.Background(), tc.queries, fastvuln.CheckOptions{Strict: tc.strict})
			if err != nil {
				t.Fatal(err)
			}
			if code := rep.ExitCode(); code != tc.want || rep.Database.Status != tc.status {
				t.Fatalf("exit %d status %s, want %d %s", code, rep.Database.Status, tc.want, tc.status)
			}
			b, err := json.Marshal(rep)
			if err != nil {
				t.Fatal(err)
			}
			schematest.CheckOutput(t, b)
			if tc.verified == nil {
				for _, r := range rep.Results {
					if r.Verdict != fastvuln.VerdictUnknown || r.Reason != fastvuln.ReasonNoDatabase {
						t.Fatalf("missing database answered %+v", r)
					}
				}
			}
		})
	}
}

func TestCheckCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := checkDB(t, nil).Check(ctx, goldenQueries, fastvuln.CheckOptions{}); err == nil {
		t.Fatal("canceled context: no error")
	}
}

func TestGroupFindings(t *testing.T) {
	got := fastvuln.GroupFindings([]vulndb.Match{
		{ID: "GHSA-a", Kind: vulndb.KindVuln, Severity: vulndb.SeverityHigh, Aliases: []string{"CVE-1"}},
		{ID: "GHSA-low", Kind: vulndb.KindVuln, Severity: vulndb.SeverityLow},
		{ID: "PYSEC-1", Kind: vulndb.KindVuln, Severity: vulndb.SeverityMedium, Aliases: []string{"CVE-1"}}, // shares CVE-1 with GHSA-a
		{ID: "MAL-1", Kind: vulndb.KindMalware, Aliases: []string{"GHSA-m"}},
		{ID: "GHSA-m", Kind: vulndb.KindVuln, Severity: vulndb.SeverityCritical}, // named by MAL-1
	})
	want := []fastvuln.Finding{
		{IDs: []string{"MAL-1", "GHSA-m"}, Kind: vulndb.KindMalware, Severity: vulndb.SeverityCritical},
		{IDs: []string{"GHSA-a", "PYSEC-1"}, Kind: vulndb.KindVuln, Severity: vulndb.SeverityHigh, Aliases: []string{"CVE-1"}},
		{IDs: []string{"GHSA-low"}, Kind: vulndb.KindVuln, Severity: vulndb.SeverityLow},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

// A report decoded from JSON gives the exit code of the check that made it.
func TestReportJSONRoundTrip(t *testing.T) {
	fresh := c0.Add(-time.Hour)
	queries := []fastvuln.Query{{Ecosystem: "npm", Name: "lodash", Version: "garbage"}}
	for _, strict := range []bool{false, true} {
		rep, err := checkDB(t, &fresh).Check(context.Background(), queries, fastvuln.CheckOptions{Strict: strict})
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		var back fastvuln.Report
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(&back, rep) || back.ExitCode() != rep.ExitCode() {
			t.Fatalf("strict %v: decoded %+v exit %d, want %+v exit %d", strict, back, back.ExitCode(), rep, rep.ExitCode())
		}
	}
}

// Skipped entries: an unreadable lockfile is no answer; a range or a missing
// version only under Strict; a finding still wins.
func TestExitCodeSkipped(t *testing.T) {
	fresh := fastvuln.Database{Status: localdb.Fresh}
	for _, tc := range []struct {
		skip   fastvuln.SkipReason
		strict bool
		vuln   int
		want   int
	}{
		{fastvuln.SkipNotPinned, false, 0, fastvuln.ExitClean},
		{fastvuln.SkipNotPinned, true, 0, fastvuln.ExitNoAnswer},
		{fastvuln.SkipUnreadable, false, 0, fastvuln.ExitNoAnswer},
		{fastvuln.SkipUnreadable, false, 1, fastvuln.ExitFindings},
	} {
		r := fastvuln.Report{Database: fresh, Strict: tc.strict, Summary: fastvuln.Summary{Vulnerable: tc.vuln}, Skipped: []fastvuln.Skip{{Source: "x", Reason: tc.skip}}}
		if got := r.ExitCode(); got != tc.want {
			t.Errorf("%+v: exit %d, want %d", tc, got, tc.want)
		}
	}
}

func TestNpmAliasCheckFindsMixedCaseAdvisory(t *testing.T) {
	root := t.TempDir()
	local, err := localdb.Open(root, fastvuln.DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	st := localdb.State{Origin: "test", VerifiedAt: c0, CheckedAt: c0}
	if err := local.Install(fixture.MalwareBundle("@Archive/LegacyName", c0.Add(-time.Hour)), st, "5ba5"); err != nil {
		t.Fatal(err)
	}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: root, Now: func() time.Time { return c0 }})
	if err != nil {
		t.Fatal(err)
	}
	checker, err := db.NewChecker(fastvuln.CheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer checker.Close()
	queries := []fastvuln.Query{{Ecosystem: "npm", Name: "@archive/legacyname", Version: "1.0.0"}}
	if result := checker.Check(queries).Results[0]; result.Verdict != fastvuln.VerdictNotVulnerable {
		t.Fatalf("ordinary check changed: %+v", result)
	}
	// Ask for aliases only on the opt-in download path.
	rep, err := checker.CheckNpmAliases(queries)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 2 || rep.Results[1].Name != "@Archive/LegacyName" || rep.Summary.Malware != 1 {
		t.Fatalf("results %+v, summary %+v", rep.Results, rep.Summary)
	}
}
