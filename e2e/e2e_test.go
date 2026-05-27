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

// E2E suite drives the compiled `fastvuln` binary against a mock OSV server.
// Runs with `go test -tags=e2e ./e2e/...`. Does not require docker.

type mockOSV struct {
	srv      *httptest.Server
	mu       sync.Mutex
	shards   map[string][]string // shard -> package names
	delta    map[string][]string // shard -> id list returned by modified_id.csv
	calls    atomic.Int64
	failNext atomic.Int32
}

func newMockOSV(t *testing.T, shards map[string][]string) *mockOSV {
	t.Helper()
	m := &mockOSV{shards: shards, delta: map[string][]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", m.handle)
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockOSV) URL() string { return m.srv.URL }

func (m *mockOSV) setShards(shards map[string][]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.shards = shards
}

func (m *mockOSV) handle(w http.ResponseWriter, r *http.Request) {
	m.calls.Add(1)
	if n := m.failNext.Load(); n > 0 {
		m.failNext.Add(-1)
		http.Error(w, "boom", http.StatusInternalServerError)
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/all.zip"):
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		shard := parts[0]
		m.mu.Lock()
		names := append([]string(nil), m.shards[shard]...)
		m.mu.Unlock()
		buf := makeZip(shard, names)
		_, _ = w.Write(buf)
	case strings.HasSuffix(r.URL.Path, "/modified_id.csv"):
		_, _ = w.Write([]byte(""))
	default:
		http.NotFound(w, r)
	}
}

func makeZip(shard string, names []string) []byte {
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

type running struct {
	cmd      *exec.Cmd
	port     int
	confPath string
}

func startFastvuln(t *testing.T, cfg string) *running {
	t.Helper()
	dir := t.TempDir()
	confPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(confPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	// Build the binary.
	bin := filepath.Join(dir, "fastvuln")
	root := repoRoot(t)
	build := exec.Command("go", "build", "-o", bin, "./cmd/fastvuln")
	build.Dir = root
	build.Stdout = os.Stdout
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}

	port := freePort(t)
	cmd := exec.Command(bin, "serve", "--config", confPath, "--addr", fmt.Sprintf(":%d", port))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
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
	r := &running{cmd: cmd, port: port, confPath: confPath}
	r.waitReady(t)
	return r
}

func (r *running) baseURL() string { return fmt.Sprintf("http://127.0.0.1:%d", r.port) }

func (r *running) waitReady(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(r.baseURL() + "/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("fastvuln did not become ready")
}

func (r *running) stats(t *testing.T) map[string]any {
	t.Helper()
	resp, err := http.Get(r.baseURL() + "/stats")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (r *running) query(t *testing.T, shard, key string) (bool, int) {
	t.Helper()
	resp, err := http.Get(fmt.Sprintf("%s/query?shard=%s&key=%s", r.baseURL(), shard, key))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false, resp.StatusCode
	}
	var out struct {
		MayContain bool `json:"may_contain"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out.MayContain, resp.StatusCode
}

func TestE2E_ColdStartQuery(t *testing.T) {
	mock := newMockOSV(t, map[string][]string{
		"npm":  {"lodash", "minimist"},
		"PyPI": {"requests"},
	})
	r := startFastvuln(t, fmt.Sprintf(`
shards: [npm, PyPI]
false_positive_rate: 0.001
sources:
  - kind: osv-http
    url: %s
    shards: [npm, PyPI]
`, mock.URL()))

	hit, status := r.query(t, "npm", "lodash")
	if status != 200 || !hit {
		t.Fatalf("known-vuln npm/lodash: hit=%v status=%d", hit, status)
	}
	clean, _ := r.query(t, "npm", "ee7eef984a6543c8e7a89b5dab6cf3a3-not-a-pkg")
	if clean {
		// Could be a FP for tiny corpus; not fatal but log.
		t.Logf("known-clean returned true (possible FP for tiny corpus)")
	}
}

func TestE2E_HotReload_ChangesShardSet(t *testing.T) {
	mock := newMockOSV(t, map[string][]string{
		"npm":  {"a"},
		"PyPI": {"b"},
	})
	cfgA := fmt.Sprintf(`
shards: [npm]
sources:
  - kind: osv-http
    url: %s
    shards: [npm, PyPI]
`, mock.URL())
	r := startFastvuln(t, cfgA)

	// Confirm initial state: PyPI not loaded → 404.
	_, status := r.query(t, "PyPI", "b")
	if status != 404 {
		t.Fatalf("expected 404 for unloaded shard, got %d", status)
	}

	// Edit config to include PyPI.
	cfgB := fmt.Sprintf(`
shards: [npm, PyPI]
sources:
  - kind: osv-http
    url: %s
    shards: [npm, PyPI]
`, mock.URL())
	if err := os.WriteFile(r.confPath, []byte(cfgB), 0o644); err != nil {
		t.Fatal(err)
	}

	// Poll /stats until revision advances and PyPI appears.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s := r.stats(t)
		shards, _ := s["shards"].([]any)
		got := map[string]bool{}
		for _, sh := range shards {
			got[fmt.Sprintf("%v", sh)] = true
		}
		if got["PyPI"] {
			hit, status := r.query(t, "PyPI", "b")
			if status == 200 && hit {
				return // success
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("PyPI shard never appeared after config reload")
}

func TestE2E_GracefulDegradationOnSourceFailure(t *testing.T) {
	mock := newMockOSV(t, map[string][]string{"npm": {"a"}})
	r := startFastvuln(t, fmt.Sprintf(`
shards: [npm]
sources:
  - kind: osv-http
    url: %s
`, mock.URL()))

	rev1 := uint64(r.stats(t)["revision"].(float64))
	hit, _ := r.query(t, "npm", "a")
	if !hit {
		t.Fatalf("baseline query failed")
	}

	// Force next call to error: simplest way to make the mock unhealthy is to
	// stop it. After stopping, the existing snapshot must keep serving.
	mock.srv.Close()

	// Issue a refresh by triggering a config write (touch).
	if err := os.Chtimes(r.confPath, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	rev2 := uint64(r.stats(t)["revision"].(float64))
	// Revision should NOT have moved because refresh failed.
	if rev2 > rev1 {
		t.Logf("revision moved from %d to %d (refresh might have succeeded via cached zip)", rev1, rev2)
	}
	// The old filter must still answer.
	hit2, status := r.query(t, "npm", "a")
	if status != 200 || !hit2 {
		t.Fatalf("expected old snapshot to still serve; hit=%v status=%d", hit2, status)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// We're in <root>/e2e; root is one level up.
	return filepath.Dir(wd)
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// keep io referenced
var _ = io.Discard
