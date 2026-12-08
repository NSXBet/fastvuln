package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln"
	"github.com/NSXBet/fastvuln/internal/fixture"
	"github.com/NSXBet/fastvuln/internal/schematest"
	"github.com/NSXBet/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/vulndb"
)

// cacheRoot returns a cache root holding fixture.CheckBundle as the default
// database, verified at verifiedAt. The report's logic is tested in the
// fastvuln package; these tests cover flags, input and output.
func cacheRoot(t *testing.T, verifiedAt time.Time) string {
	t.Helper()
	root := t.TempDir()
	db, err := localdb.Open(root, fastvuln.DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	st := localdb.State{Origin: "test", VerifiedAt: verifiedAt, CheckedAt: verifiedAt}
	if err := db.Install(fixture.CheckBundle(verifiedAt.Add(-24*time.Hour)), st, "5ba5"); err != nil {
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
	schematest.CheckOutput(t, out.Bytes())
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
