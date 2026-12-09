package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/datasource/datasourcetest"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/oci"
)

func guardTestNetwork() *atomic.Bool {
	blocked := new(atomic.Bool)
	transport := datasourcetest.LoopbackTransport(func(err error) {
		blocked.Store(true)
		fmt.Fprintln(os.Stderr, err)
	})
	http.DefaultTransport = transport
	aikidoConfig = func() fastvuln.Aikido {
		return fastvuln.Aikido{BaseURL: "http://127.0.0.1:1", Client: &http.Client{Transport: transport}}
	}
	return blocked
}

func TestAikidoV1ServeAndMetrics(t *testing.T) {
	logs := logEnv(t)
	root := cacheRoot(t, time.Now())
	// Use the existing primary DB without contacting even a fake OCI server.
	const ref = "127.0.0.1:1/fixture/bundle:current"
	primary, err := localdb.Open(root, fastvuln.DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := oci.Parse(ref)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := primary.Update(func(st *localdb.State) { st.Origin = origin.String() }); err != nil {
		t.Fatal(err)
	}
	var feedDown atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if feedDown.Load() {
			http.Error(w, "private-upstream-error", http.StatusServiceUnavailable)
			return
		}
		switch req.URL.Path {
		case "/malware_predictions.json", "/malware_pypi.json":
			fmt.Fprint(w, `[{"package_name":"fixture-feed","version":"1.0.0","reason":"MALWARE"}]`)
		default:
			http.NotFound(w, req)
		}
	}))
	defer server.Close()
	a := fastvuln.Aikido{BaseURL: server.URL, Client: &http.Client{Transport: http.DefaultTransport}}
	config := aikidoConfig
	aikidoConfig = func() fastvuln.Aikido { return a }
	t.Cleanup(func() { aikidoConfig = config })
	t.Setenv("FASTVULN_SOURCES", "")
	t.Setenv("FASTVULN_SYNC", "0")
	if code := syncCommand([]string{"--cache-dir", root, "--oci", ref, "--min-interval", "1h"}, io.Discard, io.Discard); code != 0 {
		t.Fatalf("sync exit %d", code)
	}
	if _, err := openSources(root, "AiKiDo"); err == nil {
		t.Fatal("accepted a reserved primary slot")
	}

	var stdout, stderr bytes.Buffer
	input := strings.NewReader(`[{"ecosystem":"npm","name":"fixture-feed","version":"1.0.0"}]` + "\n")
	if code := check([]string{"--cache-dir", root, "--serve"}, input, &stdout, &stderr); code != 0 {
		t.Fatalf("serve exit %d: %s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("serve: %s", stdout.String())
	}
	checkOutputSchema(t, []byte(lines[1]))
	var report fastvuln.Report
	if err := json.Unmarshal([]byte(lines[1]), &report); err != nil || report.ExitCode() != 1 || report.Summary.Malware != 1 {
		t.Fatalf("feed finding did not survive the v1 protocol: %s", lines[1])
	}
	linesLogged := logLines(t, logs)
	if len(linesLogged) != 2 || !linesLogged[0].SyncAttempt || linesLogged[0].Outcome != "skipped" ||
		len(linesLogged[0].Sources) != 1 || linesLogged[0].Sources[0].Name != fastvuln.AikidoName ||
		linesLogged[0].Sources[0].Outcome != "installed" || linesLogged[0].Sources[0].Bytes == 0 ||
		len(linesLogged[1].Sources) != 0 || linesLogged[1].Malware != 0 ||
		linesLogged[1].Vulnerable != 0 || len(linesLogged[1].Severities) != 0 {
		t.Fatalf("expected one event per command with independent sync outcomes: %+v", linesLogged)
	}
	stdout.Reset()
	if code := check([]string{"--cache-dir", root, "npm", "fixture-feed", "1.0.0"}, nil, &stdout, &stderr); code != fastvuln.ExitFindings {
		t.Fatalf("standalone feed finding: exit %d: %s", code, stderr.String())
	}
	linesLogged = logLines(t, logs)
	if len(linesLogged) != 3 {
		t.Fatalf("got %d events after the standalone check, want 3", len(linesLogged))
	}
	standalone := linesLogged[2]
	if standalone.Vulnerable != 0 || standalone.Malware != 0 || len(standalone.Severities) != 0 {
		t.Errorf("standalone event counted a feed finding: %+v", standalone)
	}
	lookupCount := ""
	for _, span := range standalone.Spans {
		if span.Name == events.SpanCheckLookup {
			for _, attr := range span.Attrs() {
				if attr.Key == events.AttrVulnerable {
					lookupCount = attr.String()
				}
			}
		}
	}
	if lookupCount != "vulnerable=0" {
		t.Errorf("lookup span should count zero OSV findings, got %q", lookupCount)
	}
	stdout.Reset()
	if code := status([]string{"--cache-dir", root}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "aikido: fresh") {
		t.Fatalf("status %d: %s %s", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	if code := stats([]string{"--cache-dir", root}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "aikido: 1 syncs, 0 failed") {
		t.Fatalf("stats %d: %s %s", code, stdout.String(), stderr.String())
	}

	feedDown.Store(true)
	// Force polls both sources even when the installed snapshots are fresh.
	stdout.Reset()
	stderr.Reset()
	if code := syncCommand([]string{"--cache-dir", root, "--oci", ref, "--min-interval", "1h", "--force", "--trigger", "timer"}, io.Discard, &stderr); code != 1 {
		t.Fatalf("OSV failure must fail sync, got %d: %s", code, stderr.String())
	}
	// With OSV up to date, its successful sync still reports the feed
	// error to JSON consumers. The metrics line keeps only the class.
	stderr.Reset()
	if code := syncCommand([]string{"--cache-dir", root, "--oci", ref, "--min-interval", "1h", "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("sync with optional feed failure: exit %d, %s", code, stderr.String())
	}
	var syncOut struct {
		Outcome string `json:"outcome"`
		Sources []struct {
			Name  string `json:"name"`
			Error string `json:"error"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &syncOut); err != nil {
		t.Fatal(err)
	}
	if syncOut.Outcome != "skipped" || len(syncOut.Sources) != 1 ||
		syncOut.Sources[0].Name != fastvuln.AikidoName ||
		!strings.Contains(syncOut.Sources[0].Error, "npm resource: feed HTTP 503") {
		t.Fatalf("missing optional feed diagnostic: %s", stdout.String())
	}
	// A cached feed failure still warns and must not turn the OSV skip
	// into a check failure or overwrite the primary outcome and error code.
	stderr.Reset()
	args := []string{"--cache-dir", root, "--sync", "--oci", ref, "npm", "lodash", "4.17.21"}
	if code := check(args, nil, &stdout, &stderr); code != 0 || !strings.Contains(stderr.String(), "aikido: sync failed") {
		t.Fatalf("optional feed failure: exit %d, %s", code, stderr.String())
	}
	linesLogged = logLines(t, logs)
	if len(linesLogged) != 6 {
		t.Fatalf("got %d events, want 6", len(linesLogged))
	}
	want := events.SourceSync{Name: fastvuln.AikidoName, Outcome: "failed", ErrorCode: events.ErrBackoff}
	for _, ev := range linesLogged[4:] {
		if !ev.SyncAttempt || ev.Outcome != "skipped" || ev.ErrorCode != "" || len(ev.Sources) != 1 || ev.Sources[0] != want {
			t.Fatalf("optional source failure not isolated from OSV metrics: %+v", ev)
		}
	}
	log := readLogs(t, logs)
	for _, secret := range []string{fastvuln.AikidoFindingID, "fixture-feed", "lodash", server.URL, ref, "feed HTTP 503", "private-upstream-error"} {
		if strings.Contains(log, secret) {
			t.Errorf("metrics contain %q: %s", secret, log)
		}
	}
	stdout.Reset()
	if code := stats([]string{"--cache-dir", root, "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("stats exit %d: %s", code, stderr.String())
	}
	var sum Summary
	if err := json.Unmarshal(stdout.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if len(sum.Sources) != 2 || sum.Sources[0].Name != "osv" || sum.Sources[1].Name != "aikido" || len(sum.Sources[1].Syncs) != 2 {
		t.Fatalf("expected independent source stats by trigger: %+v", sum.Sources)
	}
	cli, timer := sum.Sources[1].Syncs[0], sum.Sources[1].Syncs[1]
	if cli.Trigger != "cli" || cli.Outcomes["installed"] != 1 || cli.Outcomes["failed"] != 2 ||
		timer.Trigger != "timer" || timer.Outcomes["failed"] != 1 {
		t.Fatalf("wrong optional source totals: %+v", sum.Sources)
	}
	if code := check([]string{"--cache-dir", root, "--name", "missing", "npm", "lodash", "4.17.21"}, nil, io.Discard, io.Discard); code != fastvuln.ExitNoAnswer {
		t.Fatalf("optional feed satisfied mandatory OSV: exit %d", code)
	}
	t.Run("policy", func(t *testing.T) { testAikidoPolicy(t, root) })
}

func testAikidoPolicy(t *testing.T, root string) {
	const exact = "ecosystem = \"npm\"\npackage = \"fixture-feed\"\nversion = \"1.0.0\""
	for _, tc := range []struct {
		name, scope, slot string
		wantExit          int
		suppressed        int
	}{
		{"no exception", "", "osv", fastvuln.ExitFindings, 0},
		{"id only", "\n", "osv", fastvuln.ExitFindings, 0},
		{"missing ecosystem", "package = \"fixture-feed\"\nversion = \"1.0.0\"", "osv", fastvuln.ExitFindings, 0},
		{"missing package", "ecosystem = \"npm\"\nversion = \"1.0.0\"", "osv", fastvuln.ExitFindings, 0},
		{"missing version", "ecosystem = \"npm\"\npackage = \"fixture-feed\"", "osv", fastvuln.ExitFindings, 0},
		{"wrong version", strings.ReplaceAll(exact, "1.0.0", "1.0.1"), "osv", fastvuln.ExitFindings, 0},
		{"exact scope", exact, "osv", fastvuln.ExitClean, 1},
		{"exact scope without OSV", exact, "missing", fastvuln.ExitNoAnswer, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := logEnv(t)
			path := filepath.Join(t.TempDir(), "fixture-policy.toml")
			content := ""
			if tc.scope != "" {
				expires := time.Now().UTC().AddDate(0, 0, 7).Format(time.DateOnly)
				content = fmt.Sprintf("[[exceptions]]\nid = %q\nreason = \"Reviewed feed fixture\"\nexpires = %q\n%s\n",
					fastvuln.AikidoFindingID, expires, tc.scope)
			}
			writeTestPolicy(t, path, content)
			var stdout, stderr bytes.Buffer
			args := []string{"--cache-dir", root, "--name", tc.slot, "--schema-version", "2", "--policy", path, "npm", "fixture-feed", "1.0.0"}
			if code := check(args, nil, &stdout, &stderr); code != tc.wantExit {
				t.Fatalf("exit %d, want %d: %s %s", code, tc.wantExit, &stdout, &stderr)
			}
			var rep fastvuln.Report
			if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
				t.Fatal(err)
			}
			if len(rep.Results) != 1 || len(rep.Results[0].Findings) != 1-tc.suppressed ||
				rep.Summary.Suppressed != tc.suppressed || len(rep.Suppressed) != tc.suppressed {
				t.Fatalf("wrong active or suppressed findings: %s", &stdout)
			}
			if tc.suppressed != 0 && (rep.Suppressed[0].Exception.ID != fastvuln.AikidoFindingID ||
				!strings.Contains(stderr.String(), `suppressed "AIKIDO-MALWARE"`)) {
				t.Fatalf("missing suppression diagnostics: %s %s", &stdout, &stderr)
			}
			if tc.slot == "missing" && rep.Results[0].Reason != fastvuln.ReasonNoDatabase {
				t.Fatalf("exception hid the OSV coverage gap: %s", &stdout)
			}
			log := readLogs(t, logs)
			for _, private := range []string{fastvuln.AikidoFindingID, "fixture-feed", path, "Reviewed feed fixture"} {
				if strings.Contains(log, private) {
					t.Errorf("metrics leaked %q: %s", private, log)
				}
			}
			evs := logLines(t, logs)
			if len(evs) != 1 || evs[0].Malware != 0 || evs[0].Vulnerable != 0 {
				t.Fatalf("feed findings changed OSV counts: %+v", evs)
			}
		})
	}
}
