package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/internal/localdb"
)

var updateGolden = flag.Bool("update", false, "rewrite golden files")

var c0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// checkDB installs an npm-only database verified at verifiedAt.
func checkDB(t *testing.T, verifiedAt time.Time) *localdb.DB {
	t.Helper()
	mal := &fst.AdvisoryMeta{Kind: fst.KindMalware, Severity: fst.SeverityCritical, Aliases: []string{"GHSA-evil"}}
	ghsaEvil := &fst.AdvisoryMeta{Kind: fst.KindVuln, Severity: fst.SeverityHigh, Aliases: []string{"MAL-2026-1"}}
	lodash := &fst.AdvisoryMeta{Kind: fst.KindVuln, Severity: fst.SeverityCritical, Aliases: []string{"CVE-2021-23337"}}
	lodashLow := &fst.AdvisoryMeta{Kind: fst.KindVuln, Severity: fst.SeverityLow}
	data, err := fst.BuildShardFromRanges("npm", []fst.ExtractedRange{
		{Pkg: "evil", Intro: "1.0.0", Fixed: "1.0.0", Kind: fst.KindPoint, Adv: "MAL-2026-1", Meta: mal},
		{Pkg: "evil", Intro: "", Fixed: "2.0.0", Kind: fst.KindFixedExclusive, Adv: "GHSA-evil", Meta: ghsaEvil},
		{Pkg: "lodash", Intro: "", Fixed: "4.17.21", Kind: fst.KindFixedExclusive, Adv: "GHSA-35jh", Meta: lodash},
		{Pkg: "lodash", Intro: "4.0.0", Fixed: "4.17.21", Kind: fst.KindFixedExclusive, Adv: "GHSA-low", Meta: lodashLow},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := &fst.Manifest{BuiltAt: c0.Add(-24 * time.Hour), Source: "osv", Shards: []string{"npm"}}
	m.SetCursor("npm", c0.Add(-24*time.Hour))
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, m, []*fst.BuildShardResult{{Shard: "npm", Data: data}}); err != nil {
		t.Fatal(err)
	}
	db, err := localdb.Open(t.TempDir(), "osv")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Install(buf.Bytes(), localdb.State{Origin: "test", VerifiedAt: verifiedAt, CheckedAt: verifiedAt}, "sha"); err != nil {
		t.Fatal(err)
	}
	return db
}

var goldenQueries = []checkQuery{
	{"npm", "evil", "1.0.0"},
	{"npm", "lodash", "4.17.20"},
	{"npm", "lodash", "4.17.21"},
	{"npm", "lodash", "not a version"},
	{"PyPI", "django", "4.2.0"},
	{"Cargo", "serde", "1.0.0"},
}

func TestCheckGolden(t *testing.T) {
	db := checkDB(t, c0.Add(-time.Hour))
	rep, code, err := checkQueries(db, goldenQueries, checkOptions{MaxAge: 48 * time.Hour, Now: c0})
	if err != nil {
		t.Fatal(err)
	}
	if code != exitFindings {
		t.Fatalf("exit %d, want %d", code, exitFindings)
	}
	got, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "check-output.golden.json")
	if *updateGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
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
	vuln := []checkQuery{{"npm", "lodash", "4.17.20"}}
	clean := []checkQuery{{"npm", "lodash", "4.17.21"}}
	unknown := []checkQuery{{"npm", "lodash", "4.17.21"}, {"npm", "lodash", "garbage"}}
	fresh := c0.Add(-time.Hour)
	stale := c0.Add(-72 * time.Hour)
	for _, tc := range []struct {
		name     string
		verified *time.Time // nil: no database
		queries  []checkQuery
		strict   bool
		want     int
		status   localdb.Freshness
	}{
		{"fresh, clean", &fresh, clean, false, exitClean, localdb.Fresh},
		{"fresh, finding", &fresh, vuln, false, exitFindings, localdb.Fresh},
		{"stale, clean", &stale, clean, false, exitNoAnswer, localdb.Stale},
		{"stale, finding still reported", &stale, vuln, false, exitFindings, localdb.Stale},
		{"missing", nil, clean, false, exitNoAnswer, localdb.Missing},
		{"unknown tolerated", &fresh, unknown, false, exitClean, localdb.Fresh},
		{"unknown under --strict", &fresh, unknown, true, exitNoAnswer, localdb.Fresh},
		{"finding beats --strict", &fresh, append(append([]checkQuery(nil), unknown...), vuln...), true, exitFindings, localdb.Fresh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var db *localdb.DB
			if tc.verified != nil {
				db = checkDB(t, *tc.verified)
			} else {
				var err error
				if db, err = localdb.Open(t.TempDir(), "osv"); err != nil {
					t.Fatal(err)
				}
			}
			rep, code, err := checkQueries(db, tc.queries, checkOptions{MaxAge: 48 * time.Hour, Strict: tc.strict, Now: c0})
			if err != nil {
				t.Fatal(err)
			}
			if code != tc.want || rep.Database.Status != tc.status {
				t.Fatalf("exit %d status %s, want %d %s", code, rep.Database.Status, tc.want, tc.status)
			}
			if tc.verified == nil {
				for _, r := range rep.Results {
					if r.Verdict != "unknown" || r.Reason != reasonNoDatabase {
						t.Fatalf("missing database answered %+v", r)
					}
				}
			}
		})
	}
}

func TestGroupFindings(t *testing.T) {
	got := groupFindings([]fst.Match{
		{ID: "GHSA-a", Kind: fst.KindVuln, Severity: fst.SeverityHigh, Aliases: []string{"CVE-1"}},
		{ID: "GHSA-low", Kind: fst.KindVuln, Severity: fst.SeverityLow},
		{ID: "PYSEC-1", Kind: fst.KindVuln, Severity: fst.SeverityMedium, Aliases: []string{"CVE-1"}}, // shares CVE-1 with GHSA-a
		{ID: "MAL-1", Kind: fst.KindMalware, Aliases: []string{"GHSA-m"}},
		{ID: "GHSA-m", Kind: fst.KindVuln, Severity: fst.SeverityCritical}, // named by MAL-1
	})
	want := []checkFinding{
		{IDs: []string{"MAL-1", "GHSA-m"}, Kind: fst.KindMalware, Severity: fst.SeverityCritical},
		{IDs: []string{"GHSA-a", "PYSEC-1"}, Kind: fst.KindVuln, Severity: fst.SeverityHigh, Aliases: []string{"CVE-1"}},
		{IDs: []string{"GHSA-low"}, Kind: fst.KindVuln, Severity: fst.SeverityLow},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestCheckCommand(t *testing.T) {
	db := checkDB(t, time.Now().Add(-time.Hour))
	root := filepath.Dir(db.Dir)

	var out, errOut bytes.Buffer
	in := strings.NewReader(`[{"ecosystem":"npm","name":"evil","version":"1.0.0"},{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]`)
	if code := check([]string{"--cache-dir", root, "--stdin"}, in, &out, &errOut); code != exitFindings {
		t.Fatalf("exit %d, stderr %s", code, errOut.String())
	}
	var rep checkReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out.String())
	}
	if rep.Summary.Vulnerable != 1 || rep.Summary.Malware != 1 || rep.Results[0].Findings[0].Kind != fst.KindMalware {
		t.Fatalf("report %+v", rep)
	}

	out.Reset()
	if code := check([]string{"--cache-dir", root, "npm", "lodash", "4.17.20"}, nil, &out, &errOut); code != exitFindings {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out.String(), "npm lodash@4.17.20: vulnerable") || !strings.Contains(out.String(), "vuln critical GHSA-35jh (aka CVE-2021-23337)") {
		t.Fatalf("text output:\n%s", out.String())
	}

	errOut.Reset()
	if code := check([]string{"--cache-dir", t.TempDir(), "npm", "lodash", "4.17.21"}, nil, &out, &errOut); code != exitNoAnswer || !strings.Contains(errOut.String(), "fastvuln sync") {
		t.Fatalf("missing database: exit %d, stderr %q", code, errOut.String())
	}
	if code := check([]string{"npm"}, nil, &out, &errOut); code != exitNoAnswer {
		t.Fatalf("bad usage exit %d", code)
	}
	if code := check([]string{"--cache-dir", root, "--stdin"}, strings.NewReader("not json"), &out, &errOut); code != exitNoAnswer {
		t.Fatalf("bad stdin exit %d", code)
	}
}
