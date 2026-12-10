//go:build fastvuln_e2e

package installproxy

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestE2EProxyBlocksNonLoopbackBeforeDial(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "dial-blocked")
	t.Setenv("FASTVULN_E2E_NETWORK_VIOLATION", marker)
	p, err := Start(Config{Hosts: DefaultHosts(), Decide: func(context.Context, []Artifact) (string, error) { return "", nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // The old dialer must not resolve or connect, even on the red run.
	defer func() {
		got, _ := recover().(string)
		if !strings.Contains(got, "test network guard blocked a non-loopback request") {
			t.Fatal("the E2E proxy did not refuse the non-loopback destination before dialing")
		}
		if data, err := os.ReadFile(marker); err != nil || !strings.Contains(string(data), got) {
			t.Fatalf("the E2E harness did not get a violation marker: %s, %v", data, err)
		}
	}()
	conn, _ := p.cfg.dial(ctx, "tcp", net.JoinHostPort("pypi.org", "443"))
	if conn != nil {
		_ = conn.Close()
	}
}
