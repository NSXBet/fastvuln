package installproxy

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func probeRoots(t *testing.T, tool, bin, dir string, env Env, user Settings) *x509.CertPool {
	t.Helper()
	var err error
	user.DefaultRoots, err = ReadDefaultRoots(t.Context(), env, dir, bin, tool, nil, user)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := RootPool(env, user, tool)
	if err != nil {
		t.Fatal(err)
	}
	return pool
}

func TestRealNodeAndBunRootsDoNotWidenToTheSystem(t *testing.T) {
	system, err := NewAuthority([]string{"registry.test"})
	if err != nil {
		t.Fatal(err)
	}
	extra, err := NewAuthority([]string{"registry.test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ runtime, tool string }{{"node", "yarn"}, {"bun", "bun"}} {
		t.Run(tc.runtime, func(t *testing.T) {
			bin := need(t, tc.runtime)
			dir := writeFiles(t, map[string]string{
				"system.pem": string(system.CertPEM()), "extra.pem": string(extra.CertPEM()),
				"launcher": "#!" + bin + "\n",
			})
			withSystemRoots(t, filepath.Join(dir, "system.pem"))
			env := Env{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "NODE_EXTRA_CA_CERTS=" + filepath.Join(dir, "extra.pem")}
			launcher := bin
			if tc.runtime == "node" {
				launcher = filepath.Join(dir, "launcher")
			}
			pool := probeRoots(t, tc.tool, launcher, dir, env, Settings{})
			for _, root := range []struct {
				pem  []byte
				want bool
			}{{system.CertPEM(), false}, {extra.CertPEM(), true}} {
				block, _ := pem.Decode(root.pem)
				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = cert.Verify(x509.VerifyOptions{Roots: pool}); (err == nil) != root.want {
					t.Errorf("trust synthetic root = %t, want %t", err == nil, root.want)
				}
			}
		})
	}
}

func TestNodeProbeHonoursSystemRootsWhenRequested(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses the OpenSSL system bundle override on Linux")
	}
	node := need(t, "node")
	system, err := NewAuthority([]string{"registry.test"})
	if err != nil {
		t.Fatal(err)
	}
	dir := writeFiles(t, map[string]string{
		"local.pem": string(system.CertPEM()), "launcher": "#!" + node + "\n",
	})
	local := filepath.Join(dir, "local.pem")
	env := Env{
		"PATH=" + os.Getenv("PATH"), "HOME=" + dir,
		"NODE_USE_SYSTEM_CA=1", "SSL_CERT_FILE=" + local, "SSL_CERT_DIR=" + dir,
	}
	pool := probeRoots(t, "yarn", filepath.Join(dir, "launcher"), dir, env, Settings{})
	block, _ := pem.Decode(system.CertPEM())
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("the requested system root was dropped: %v", err)
	}
}

func TestPoetryUsesRequestsRuntimeBundleForBothTLSHops(t *testing.T) {
	bin := need(t, "poetry")
	dir := t.TempDir()
	env := Env{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}
	roots, err := ReadDefaultRoots(t.Context(), env, dir, bin, "poetry", nil, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := NewAuthority([]string{"registry.test"})
	if err != nil {
		t.Fatal(err)
	}
	// If WriteTrust silently substituted the system bundle, it would
	// include this synthetic root in the child's Requests bundle.
	system := writeFiles(t, map[string]string{"system.pem": string(authority.CertPEM())})
	withSystemRoots(t, filepath.Join(system, "system.pem"))
	user := Settings{DefaultRoots: roots}
	if _, err := RootPool(env, user, "poetry"); err != nil {
		t.Fatal(err)
	}
	trust, err := WriteTrust(env, user, "poetry", authority.CertPEM())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = trust.Remove() })
	bundle, err := os.ReadFile(trust.Files["REQUESTS_CA_BUNDLE"])
	if err != nil || !bytes.Equal(bundle, joinPEM(roots, authority.CertPEM())) {
		t.Fatal("Poetry's child lost the Requests runtime roots")
	}
}
