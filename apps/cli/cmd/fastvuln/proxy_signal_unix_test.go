//go:build !windows

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

func TestProxyInterruptDuringPreflight(t *testing.T) {
	const child = "FASTVULN_TEST_PREFLIGHT_INTERRUPT"
	if os.Getenv(child) == "1" {
		os.Exit(wrap("npm", []string{"install", "lodash"}, os.Stdin, os.Stdout, os.Stderr))
	}
	newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	t.Setenv("FASTVULN_HOOK", "1")
	project := t.TempDir()
	manifest := filepath.Join(project, "package.json")
	if err := os.WriteFile(manifest, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(project, "ready")
	t.Setenv("FASTVULN_TEST_MARKER", marker)
	t.Setenv(child, "1")
	script := `#!/bin/sh
case "$*" in
  "config list install "*) /bin/cat <<'CONF'
; "default" config from default values
prefix = "/usr"
location = "user"
global = false
package-lock = true
save = true
cafile = null
ca = null
strict-ssl = true
proxy = null
https-proxy = null
CONF
  exit 0 ;;
  "config list --logs-max=0 --update-notifier=false") printf '; node bin location = %s/node\n' "$PATH"; exit 0 ;;
  "config list "*) echo 'unexpected npm configuration query' >&2; exit 7 ;;
  "prefix "*) pwd -P; exit 0 ;;
  *--package-lock-only*) ;;
  *) printf 'install started' > installed; exit 0 ;;
esac
printf 'changed\n' > package.json
printf '%s\n%s\n' "$$" "$SSL_CERT_FILE" > "$FASTVULN_TEST_MARKER"
exec /bin/sleep 30
`
	if err := os.WriteFile(filepath.Join(os.Getenv("PATH"), "npm"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "-test.run=^TestProxyInterruptDuringPreflight$")
	cmd.Dir, cmd.Stdout, cmd.Stderr = project, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var cert string
	for cert == "" {
		data, _ := os.ReadFile(marker)
		if pidText, path, ok := strings.Cut(strings.TrimSpace(string(data)), "\n"); ok && path != "" {
			if pid, err := strconv.Atoi(pidText); err == nil && pid > 0 {
				if process, err := os.FindProcess(pid); err == nil {
					t.Cleanup(func() { _ = process.Kill(); _ = process.Release() })
				}
			}
			cert = path
			break
		}
		select {
		case err := <-done:
			t.Fatalf("wrapper exited before preflight: %v", err)
		case <-ctx.Done():
			t.Fatal("preflight did not start")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := os.Stat(cert); err != nil {
		t.Fatalf("preflight did not get a certificate bundle: %v", err)
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	if err := <-done; cmd.ProcessState.ExitCode() != fastvuln.ExitNoAnswer {
		t.Errorf("interrupted wrapper should exit with no answer: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(cert)); !os.IsNotExist(err) {
		t.Errorf("certificate directory was left behind: %v", err)
	}
	if data, err := os.ReadFile(manifest); err != nil || string(data) != "{}\n" {
		t.Errorf("manifest was not restored: %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(project, "installed")); !os.IsNotExist(err) {
		t.Errorf("install ran after interruption: %v", err)
	}
}
