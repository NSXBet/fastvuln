//go:build realosv

package e2e_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestRealOSV_ProxyAgainstUpstream boots examples/osv-proxy against the actual
// public OSV.dev and asserts the bloom pre-filter behaves correctly against a
// real dataset.
//
// Runs only under -tags=realosv (gated by a separate nightly CI job). Will be
// slow (~30-60s for first refresh) and depends on the public internet.
//
// What it proves:
//   - The OSV.dev GCS bucket still serves what we expect (layout regression detector).
//   - The bloom pre-filter routes known-vulnerable packages to "slow" and
//     truly-random package names to "fast".
//   - A small load test produces a healthy cache_hit_ratio.
func TestRealOSV_ProxyAgainstUpstream(t *testing.T) {
	if os.Getenv("CI") == "" && os.Getenv("FASTVULN_ALLOW_REAL_OSV") == "" {
		t.Skip("set FASTVULN_ALLOW_REAL_OSV=1 to run locally")
	}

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
	cmd := exec.Command(bin,
		"--addr", fmt.Sprintf(":%d", port),
		"--shards", "Hex,crates.io", // small, fast to download
		"--snapshot", filepath.Join(dir, "snap.bin"),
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
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
			}
		}
	})

	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	// Real-OSV refresh can take 30s+; allow longer than the unit e2e.
	waitReadyLong(t, base, 90*time.Second)

	// Sanity: stats look real.
	stats := getStats(t, base)
	t.Logf("snapshot stats: %s", compact(stats))
	shards, _ := stats["shards"].([]any)
	if len(shards) < 2 {
		t.Fatalf("expected at least 2 shards loaded, got %v", shards)
	}

	// A known-vulnerable crates.io package: `time` (RUSTSEC-2020-0071). The
	// specific advisory ID may change, but the package name has been in OSV
	// for years. We assert "slow path" + non-empty vulns.
	resp, body := doQuery(t, base, "crates.io", "time")
	if got := resp.Header.Get("X-Fastvuln-Path"); got != "slow" {
		t.Fatalf("expected slow path for crates.io/time, got %q\nbody=%s", got, string(body))
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), `"id":`) {
		t.Fatalf("upstream payload missing vuln id; body=%s", string(body))
	}

	// A truly random package name: should be fast.
	resp, body = doQuery(t, base, "crates.io", "fastvuln-test-zzz-no-such-crate-7c4a")
	if got := resp.Header.Get("X-Fastvuln-Path"); got != "fast" {
		t.Fatalf("expected fast path for random name, got %q\nbody=%s", got, string(body))
	}
	if !strings.Contains(string(body), `"vulns":[]`) {
		t.Fatalf("expected empty vulns on fast path, got %s", string(body))
	}

	// Small load: 50 random package names. Cache_hit_ratio should be high.
	for i := 0; i < 50; i++ {
		_, _ = doQuery(t, base, "crates.io", fmt.Sprintf("fastvuln-load-%d-%d", i, time.Now().UnixNano()))
	}
	final := getStats(t, base)
	ratio, _ := final["cache_hit_ratio"].(float64)
	if ratio < 0.9 {
		t.Fatalf("expected cache_hit_ratio >= 0.9 on random load, got %.3f\nstats=%s", ratio, compact(final))
	}
	t.Logf("cache_hit_ratio=%.3f cache_hit_clean=%v cache_miss=%v",
		ratio, final["cache_hit_clean"], final["cache_miss"])

	// Logs should evidence the real upstream call for crates.io/time.
	logs := logbuf.String()
	if !strings.Contains(logs, `package=time`) || !strings.Contains(logs, `path=slow`) {
		t.Fatalf("logs missing expected real-OSV evidence.\nlogs=%s", lastNLines(logs, 20))
	}
	t.Logf("--- last log lines ---\n%s", lastNLines(logs, 8))
}

func waitReadyLong(t *testing.T, base string, max time.Duration) {
	t.Helper()
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		resp, err := http.Get(base + "/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatal("osv-proxy did not become ready within deadline")
}

func getStats(t *testing.T, base string) map[string]any {
	t.Helper()
	resp, body := doGet(t, base+"/stats")
	if resp.StatusCode != 200 {
		t.Fatalf("/stats status=%d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func compact(m map[string]any) string {
	b, _ := json.Marshal(m)
	return string(b)
}
