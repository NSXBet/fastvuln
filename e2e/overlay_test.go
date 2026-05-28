//go:build e2e

package e2e_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestE2E_Overlay_CatchesNewAdvisoryWithoutRestart proves the FULL chain works:
//
//   1. Boot proxy with overlay polling enabled (every 250ms).
//   2. Pre-condition: package "novel-pkg" is unknown — fast path, "vulns":[].
//   3. Mock starts advertising "novel-pkg" via modified_id.csv as a new advisory.
//   4. Without restarting the proxy, query "novel-pkg" again within a few seconds.
//   5. The proxy MUST now route to slow path (overlay flagged it).
//   6. /stats reflects overlay_size grew and overlay.npm cursor advanced.
//   7. Logs show "overlay poll" with additions > 0.
//
// This is the staleness mitigation working end-to-end.
func TestE2E_Overlay_CatchesNewAdvisoryWithoutRestart(t *testing.T) {
	mock := newOverlayMock(t)

	// Initial dataset: only baseline-vuln is in the bloom.
	mock.setBaseline("npm", []string{"baseline-vuln"})

	// Build & start the proxy.
	dir := t.TempDir()
	bin := filepath.Join(dir, "osv-proxy")
	build := exec.Command("go", "build", "-o", bin, "./examples/osv-proxy")
	build.Dir = repoRootE2E(t)
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}
	port := freePortE2E(t)
	cmd := exec.Command(bin,
		"--addr", fmt.Sprintf(":%d", port),
		"--shards", "npm",
		"--upstream", mock.srv.URL,
		"--osv-data-url", mock.srv.URL,
		"--snapshot", filepath.Join(dir, "snap.bin"),
		"--refresh", "0s",
		"--overlay-poll", "250ms",
	)
	var logbuf safeBuf
	cmd.Stdout = &logbuf
	cmd.Stderr = &logbuf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			done := make(chan struct{})
			go func() { _, _ = cmd.Process.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
			}
		}
	})

	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	waitReadyE2E(t, base)

	// === Pre-condition: novel-pkg is unknown → fast path, no upstream call.
	beforeUp := mock.upstreamCalls.Load()
	resp, body := doQuery(t, base, "npm", "novel-pkg")
	assertStatus(t, resp, 200)
	assertHeader(t, resp, "X-Fastvuln-Path", "fast")
	if !strings.Contains(string(body), `"vulns":[]`) {
		t.Fatalf("baseline body unexpected: %s", string(body))
	}
	if afterUp := mock.upstreamCalls.Load(); afterUp != beforeUp {
		t.Fatalf("baseline fast path unexpectedly called upstream: %d → %d", beforeUp, afterUp)
	}

	// === Step 3: mock starts publishing novel-pkg as a NEW advisory.
	mock.publishNew("npm", "GHSA-novel", "novel-pkg")

	// === Step 4-5: wait for overlay to pick it up (within a few poll cycles).
	deadline := time.Now().Add(5 * time.Second)
	flagged := false
	for time.Now().Before(deadline) {
		resp, _ := doQuery(t, base, "npm", "novel-pkg")
		if resp.Header.Get("X-Fastvuln-Path") == "slow" {
			flagged = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !flagged {
		t.Fatalf("overlay never detected novel-pkg; logs:\n%s", lastNLines(logbuf.String(), 30))
	}

	// === Step 6: /stats reflects the overlay state.
	statsResp, statsBody := doGet(t, base+"/stats")
	if statsResp.StatusCode != 200 {
		t.Fatalf("/stats status=%d", statsResp.StatusCode)
	}
	var stats map[string]any
	if err := json.Unmarshal(statsBody, &stats); err != nil {
		t.Fatal(err)
	}
	ovl, ok := stats["overlay"].(map[string]any)
	if !ok {
		t.Fatalf("/stats missing overlay block: %s", string(statsBody))
	}
	npmStats, ok := ovl["npm"].(map[string]any)
	if !ok {
		t.Fatalf("/stats overlay.npm missing: %v", ovl)
	}
	size, _ := npmStats["Size"].(float64)
	if size < 1 {
		t.Fatalf("/stats overlay.npm.Size = %v, want >= 1", size)
	}
	cursor, _ := npmStats["Cursor"].(string)
	if cursor == "" {
		t.Fatalf("/stats overlay.npm.Cursor is empty; full block: %v", npmStats)
	}

	// === Step 7: logs show the overlay polling and finding new entries.
	time.Sleep(100 * time.Millisecond)
	logs := logbuf.String()
	for _, want := range []string{
		`msg="overlay poll"`,
		`additions=1`,
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("logs missing %q.\nlast lines:\n%s", want, lastNLines(logs, 20))
		}
	}

	t.Logf("overlay flagged novel-pkg; final overlay stats: %v", npmStats)
	t.Logf("--- proxy log tail ---\n%s", lastNLines(logbuf.String(), 12))
}

// -----------------------------------------------------------------------------
// overlayMock — serves both the bloom-rebuild data plane and the modified_id
// stream, plus a fake /v1/query for the slow-path proxy.

type overlayMock struct {
	srv           *httptest.Server
	mu            sync.Mutex
	baseline      map[string][]string                // shard → package names baked into all.zip
	modified      map[string][]modRow                // shard → reverse-chrono rows
	records       map[string]map[string][]string     // shard → id → package names
	upstreamCalls atomic.Int64
}

type modRow struct {
	ts string // ISO timestamp, lexicographically comparable
	id string
}

func newOverlayMock(t *testing.T) *overlayMock {
	t.Helper()
	m := &overlayMock{
		baseline: map[string][]string{},
		modified: map[string][]modRow{},
		records:  map[string]map[string][]string{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", m.handle)
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *overlayMock) setBaseline(shard string, packages []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.baseline[shard] = append([]string(nil), packages...)
}

// publishNew prepends an entry to modified_id.csv and registers the record so
// FetchRecord can find it.
func (m *overlayMock) publishNew(shard, id, pkg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	m.modified[shard] = append([]modRow{{ts: ts, id: id}}, m.modified[shard]...)
	if m.records[shard] == nil {
		m.records[shard] = make(map[string][]string)
	}
	m.records[shard][id] = []string{pkg}
}

func (m *overlayMock) handle(w http.ResponseWriter, r *http.Request) {
	path := strings.Trim(r.URL.Path, "/")
	switch {
	case strings.HasSuffix(path, "/all.zip"):
		shard := strings.TrimSuffix(path, "/all.zip")
		m.mu.Lock()
		names := append([]string(nil), m.baseline[shard]...)
		m.mu.Unlock()
		_, _ = w.Write(makeZipOverlay(shard, names))
	case strings.HasSuffix(path, "/modified_id.csv"):
		shard := strings.TrimSuffix(path, "/modified_id.csv")
		m.mu.Lock()
		rows := append([]modRow(nil), m.modified[shard]...)
		m.mu.Unlock()
		var buf bytes.Buffer
		for _, row := range rows {
			fmt.Fprintf(&buf, "%s,%s/%s\n", row.ts, shard, row.id)
		}
		_, _ = w.Write(buf.Bytes())
	case strings.HasSuffix(path, ".json"):
		// /<shard>/<id>.json
		parts := strings.SplitN(path, "/", 2)
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		shard := parts[0]
		id := strings.TrimSuffix(parts[1], ".json")
		m.mu.Lock()
		pkgs := m.records[shard][id]
		m.mu.Unlock()
		if len(pkgs) == 0 {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": id,
			"affected": []map[string]any{
				{"package": map[string]string{"ecosystem": shard, "name": pkgs[0]}},
			},
		})
	case path == "v1/query":
		m.upstreamCalls.Add(1)
		var q struct {
			Package struct{ Name, Ecosystem string } `json:"package"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		_ = json.Unmarshal(body, &q)
		fmt.Fprintf(w, `{"vulns":[{"id":"E2E-%s-%s","summary":"slow-path mock"}]}`,
			q.Package.Ecosystem, q.Package.Name)
	default:
		http.NotFound(w, r)
	}
}

func makeZipOverlay(shard string, names []string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range names {
		body := fmt.Sprintf(`{"id":"GHSA-%s","affected":[{"package":{"ecosystem":"%s","name":"%s"}}]}`, n, shard, n)
		w, _ := zw.Create(n + ".json")
		_, _ = w.Write([]byte(body))
	}
	_ = zw.Close()
	return buf.Bytes()
}
