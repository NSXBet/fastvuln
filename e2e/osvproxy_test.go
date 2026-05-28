//go:build e2e

package e2e_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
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

// TestOSVProxy_EndToEnd asserts the full request lifecycle of examples/osv-proxy
// against a mock OSV (both the GCS data dump *and* the /v1/query upstream are
// faked). On every PR. No internet required.
//
// What it proves:
//   - Cold start downloads the per-ecosystem all.zip (data plane)
//   - Cache HIT (negative): bloom proves clean → 200 + X-Fastvuln-Path=fast,
//     no upstream call observed
//   - Cache MISS: bloom says maybe → upstream call observed, X-Fastvuln-Path=slow,
//     upstream payload forwarded verbatim
//   - Unsupported shard → 404 + X-Fastvuln-Path=unsupported
//   - /stats counters reflect the above
//   - Structured logs contain the expected path=fast | path=slow | path=unsupported lines
func TestOSVProxy_EndToEnd(t *testing.T) {
	var (
		dataCalls     atomic.Int64
		upstreamCalls atomic.Int64
	)

	mux := http.NewServeMux()

	// Fake OSV GCS bucket: serves <shard>/all.zip containing the known-vuln list.
	mux.HandleFunc("/npm/all.zip", func(w http.ResponseWriter, _ *http.Request) {
		dataCalls.Add(1)
		_, _ = w.Write(makeZipE2E("npm", []string{"lodash", "minimist", "axios"}))
	})
	mux.HandleFunc("/PyPI/all.zip", func(w http.ResponseWriter, _ *http.Request) {
		dataCalls.Add(1)
		_, _ = w.Write(makeZipE2E("PyPI", []string{"requests-evil"}))
	})

	// Fake api.osv.dev/v1/query — the proxy's "slow path" target.
	mux.HandleFunc("/v1/query", func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		var q struct {
			Package struct{ Name, Ecosystem string } `json:"package"`
		}
		_ = json.Unmarshal(body, &q)
		// Return a synthetic vuln so the test can verify forward-on-200 behavior.
		fmt.Fprintf(w, `{"vulns":[{"id":"E2E-%s-%s","summary":"synthetic for test"}]}`,
			q.Package.Ecosystem, q.Package.Name)
	})

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	// Build & start the proxy binary.
	dir := t.TempDir()
	bin := filepath.Join(dir, "osv-proxy")
	root := repoRootE2E(t)
	build := exec.Command("go", "build", "-o", bin, "./examples/osv-proxy")
	build.Dir = root
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}

	port := freePortE2E(t)
	snapPath := filepath.Join(dir, "snap.bin")
	cmd := exec.Command(bin,
		"--addr", fmt.Sprintf(":%d", port),
		"--shards", "npm,PyPI",
		"--upstream", server.URL,
		"--osv-data-url", server.URL,
		"--snapshot", snapPath,
		"--refresh", "0s",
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

	// At this point the proxy has loaded its bloom from our fake data plane.
	if dataCalls.Load() < 2 {
		t.Fatalf("expected at least 2 data-plane fetches (npm, PyPI), got %d", dataCalls.Load())
	}

	// === Scenario 1: cache HIT (negative). lodash is in the bloom → "maybe" →
	// actually this hits the upstream because we put it in the dump. We want
	// a TRUE negative: query a package NOT in the dump.
	beforeUp := upstreamCalls.Load()
	res, body := doQuery(t, base, "npm", "definitely-not-in-the-dump-xyz")
	assertHeader(t, res, "X-Fastvuln-Path", "fast")
	assertStatus(t, res, 200)
	if !strings.Contains(string(body), `"vulns":[]`) {
		t.Fatalf("fast path body = %q; want vulns:[]", string(body))
	}
	if afterUp := upstreamCalls.Load(); afterUp != beforeUp {
		t.Fatalf("fast path triggered upstream call: before=%d after=%d", beforeUp, afterUp)
	}

	// === Scenario 2: cache MISS. lodash IS in the dump → bloom returns maybe →
	// proxy forwards to upstream and we get the synthetic vuln back.
	beforeUp = upstreamCalls.Load()
	res, body = doQuery(t, base, "npm", "lodash")
	assertHeader(t, res, "X-Fastvuln-Path", "slow")
	assertStatus(t, res, 200)
	if !strings.Contains(string(body), "E2E-npm-lodash") {
		t.Fatalf("slow path body did not forward upstream payload: %q", string(body))
	}
	if afterUp := upstreamCalls.Load(); afterUp != beforeUp+1 {
		t.Fatalf("slow path did not call upstream exactly once: before=%d after=%d", beforeUp, afterUp)
	}

	// === Scenario 3: unsupported shard.
	res, _ = doQuery(t, base, "Go", "anything")
	assertHeader(t, res, "X-Fastvuln-Path", "unsupported")
	assertStatus(t, res, 404)

	// === Scenario 4: /stats counters reflect the three queries above.
	statsRes, statsBody := doGet(t, base+"/stats")
	if statsRes.StatusCode != 200 {
		t.Fatalf("/stats status=%d", statsRes.StatusCode)
	}
	var stats map[string]any
	if err := json.Unmarshal(statsBody, &stats); err != nil {
		t.Fatal(err)
	}
	mustCounter(t, stats, "cache_hit_clean", 1)
	mustCounter(t, stats, "cache_miss", 1)
	mustCounter(t, stats, "unsupported_shard", 1)
	mustCounter(t, stats, "total_requests", 3)

	// === Scenario 5: logs contain structured evidence of each path.
	// Allow a brief moment for stdout to flush.
	time.Sleep(100 * time.Millisecond)
	logs := logbuf.String()
	for _, want := range []string{
		`path=fast`,
		`path=slow`,
		`path=unsupported`,
		`msg="refresh ok"`,
		`msg=listening`,
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("logs missing %q.\n--- logs ---\n%s\n--- end ---", want, logs)
		}
	}

	t.Logf("--- proxy logs (excerpt) ---\n%s", lastNLines(logs, 12))
}

// -----------------------------------------------------------------------------
// helpers

type safeBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *safeBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func makeZipE2E(ecosystem string, names []string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range names {
		body := fmt.Sprintf(`{"id":"GHSA-%s","affected":[{"package":{"ecosystem":"%s","name":"%s"}}]}`, n, ecosystem, n)
		w, _ := zw.Create(n + ".json")
		_, _ = w.Write([]byte(body))
	}
	_ = zw.Close()
	return buf.Bytes()
}

func waitReadyE2E(t *testing.T, base string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(base + "/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("osv-proxy did not become ready")
}

func doQuery(t *testing.T, base, ecosystem, name string) (*http.Response, []byte) {
	t.Helper()
	body := fmt.Sprintf(`{"package":{"name":%q,"ecosystem":%q}}`, name, ecosystem)
	resp, err := http.Post(base+"/v1/query", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

func doGet(t *testing.T, url string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

func assertStatus(t *testing.T, resp *http.Response, want int) {
	t.Helper()
	if resp.StatusCode != want {
		t.Fatalf("status=%d want %d", resp.StatusCode, want)
	}
}

func assertHeader(t *testing.T, resp *http.Response, key, want string) {
	t.Helper()
	if got := resp.Header.Get(key); got != want {
		t.Fatalf("header %s=%q want %q", key, got, want)
	}
}

func mustCounter(t *testing.T, stats map[string]any, key string, want int) {
	t.Helper()
	v, ok := stats[key]
	if !ok {
		t.Fatalf("stats missing %q", key)
	}
	f, ok := v.(float64)
	if !ok {
		t.Fatalf("stats[%q] = %T %v, want number", key, v, v)
	}
	if int(f) != want {
		t.Fatalf("stats[%q] = %v, want %d", key, f, want)
	}
}

func lastNLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) <= n {
		return s
	}
	return strings.Join(lines[len(lines)-n:], "\n")
}

func repoRootE2E(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(wd)
}

func freePortE2E(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
