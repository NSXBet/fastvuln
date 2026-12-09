package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

func sourceFixture(t *testing.T) string {
	t.Helper()
	t.Setenv("FASTVULN_SOURCES", "")
	t.Setenv("FASTVULN_SYNC", "0")
	t.Setenv("FASTVULN_NO_EVENTS", "1")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `[{"package_name":"evil","version":"1.0.0","reason":"MALWARE"}]`)
	}))
	t.Cleanup(server.Close)
	config := aikidoConfig
	aikidoConfig = func() fastvuln.Aikido { return fastvuln.Aikido{BaseURL: server.URL} }
	t.Cleanup(func() { aikidoConfig = config })
	return cacheRoot(t, time.Now())
}

func TestV2SourceReport(t *testing.T) {
	root := sourceFixture(t)
	db, err := openSources(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.feed.SyncAikido(t.Context(), *db.aikido, fastvuln.SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	feed, err := localdb.Open(filepath.Dir(db.feed.Dir()), fastvuln.AikidoName)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, status string
		answered     bool
	}{
		{"both-fresh", "fresh", true},
		{"stale-feed", "stale", true},
		{"failed-feed", "failed", true},
		{"feed-off", "off", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			switch tc.status {
			case "stale":
				if _, err := feed.Update(func(st *localdb.State) { st.VerifiedAt = time.Now().Add(-3 * time.Hour) }); err != nil {
					t.Fatal(err)
				}
			case "failed":
				if _, err := feed.Update(func(st *localdb.State) { st.FailedAt = time.Now() }); err != nil {
					t.Fatal(err)
				}
			case "off":
				t.Setenv("FASTVULN_SOURCES", "osv")
			}
			var stdout, stderr bytes.Buffer
			args := []string{"--cache-dir", root, "--schema-version", "2", "npm", "evil", "1.0.0"}
			if code := check(args, nil, &stdout, &stderr); code != fastvuln.ExitFindings {
				t.Fatalf("exit %d: %s %s", code, &stdout, &stderr)
			}
			schema, err := loadSchema("check-output.v2.json")
			validateOutputSchema(t, schema, err, stdout.Bytes())
			var out struct {
				Results []struct{ Findings []struct{ Source string } }
				Sources []struct {
					Name, Status    string
					Answered        bool
					AgeSeconds      *int64 `json:"age_seconds"`
					CoverageReduced bool   `json:"coverage_reduced"`
				}
			}
			if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if len(out.Sources) != 2 || out.Sources[0].Name != "osv" || !out.Sources[0].Answered ||
				out.Sources[0].Status != "fresh" || out.Sources[0].CoverageReduced || out.Sources[0].AgeSeconds == nil {
				t.Fatalf("missing healthy OSV source: %s", &stdout)
			}
			a := out.Sources[1]
			if a.Name != "aikido" || a.Status != tc.status || a.Answered != tc.answered ||
				a.CoverageReduced != (tc.status != "fresh") || (a.AgeSeconds != nil) != tc.answered {
				t.Fatalf("wrong optional source health: %s", &stdout)
			}
			got := map[string]int{}
			for _, f := range out.Results[0].Findings {
				got[f.Source]++
			}
			if got["osv"] != 1 || (got["aikido"] == 1) != tc.answered || len(got) != len(out.Results[0].Findings) {
				t.Fatalf("missing finding provenance: %s", &stdout)
			}
		})
	}
}
