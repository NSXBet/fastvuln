package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/apps/cli/internal/installproxy"
	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

func TestWrapBehindProxyDoesNotWidenNpmCafile(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	other, err := installproxy.NewAuthority([]string{"example.org"})
	if err != nil {
		t.Fatal(err)
	}
	cafile := filepath.Join(t.TempDir(), "cafile.pem")
	if err := os.WriteFile(cafile, other.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("npm_config_cafile", cafile)
	t.Setenv("PIP_CERT", f.roots)
	t.Setenv("NODE_EXTRA_CA_CERTS", f.roots)
	if code, stdout, stderr := f.npx("/lodash"); code != fastvuln.ExitNoAnswer || !strings.Contains(stdout, "502 ") || !strings.Contains(stderr, "x509:") || len(f.asked()) != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q, registry paths %v", code, stdout, stderr, f.asked())
	}
}

func TestWrapBehindProxyRefusesUnusableCafile(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	t.Setenv("npm_config_cafile", filepath.Join(t.TempDir(), "missing.pem"))
	if code, stdout, stderr := f.npx("/lodash"); code != fastvuln.ExitNoAnswer || stdout != "" || !strings.Contains(stderr, "cafile") || len(f.asked()) != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q, registry paths %v", code, stdout, stderr, f.asked())
	}
}

// The command keeps the trust it had. A bundle of the user stays what its
// variable names, with the authority of the proxy added and nothing else:
// not the system roots, not the bundle of another variable.
func TestWrapBehindProxyKeepsTheUsersBundles(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	// SSL_CERT_FILE is the fixture's: a bundle with the registry's
	// certificate, which no system root signed. A second bundle, for
	// requests, and one more for Node.
	registryPEM, err := os.ReadFile(f.roots)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	corp := filepath.Join(dir, "corp.pem")
	extra := filepath.Join(dir, "extra.pem")
	for path, comment := range map[string]string{corp: "corp bundle\n", extra: "extra for node\n"} {
		if err := os.WriteFile(path, append([]byte(comment), registryPEM...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dump := t.TempDir()
	t.Setenv("REQUESTS_CA_BUNDLE", corp)
	t.Setenv("NODE_EXTRA_CA_CERTS", extra)
	t.Setenv("FASTVULN_TEST_DUMP", dump)

	code, stdout, stderr := f.npx("/lodash/-/lodash-4.17.21.tgz")
	// The download worked: the proxy verified the registry against the
	// bundle of the user, and the tool trusted the proxy.
	if code != 0 || stderr != "" || !strings.Contains(stdout, "200 content of /lodash/-/lodash-4.17.21.tgz") {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	got := map[string]string{}
	entries, _ := os.ReadDir(dump)
	for _, e := range entries {
		data, _ := os.ReadFile(filepath.Join(dump, e.Name()))
		got[e.Name()] = string(data)
	}
	authority := strings.TrimPrefix(got["SSL_CERT_FILE"], strings.TrimSpace(string(registryPEM))+"\n")
	if strings.Count(authority, "BEGIN CERTIFICATE") != 1 || strings.Count(got["SSL_CERT_FILE"], "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("SSL_CERT_FILE of the command is not the bundle of the user and one more certificate:\n%s", got["SSL_CERT_FILE"])
	}
	for name, want := range map[string]string{
		"CURL_CA_BUNDLE":      strings.TrimSpace(string(registryPEM)) + "\n" + authority, // curl falls back to SSL_CERT_FILE
		"REQUESTS_CA_BUNDLE":  "corp bundle\n" + strings.TrimSpace(string(registryPEM)) + "\n" + authority,
		"PIP_CERT":            "corp bundle\n" + strings.TrimSpace(string(registryPEM)) + "\n" + authority, // pip falls back to requests
		"NODE_EXTRA_CA_CERTS": "extra for node\n" + strings.TrimSpace(string(registryPEM)) + "\n" + authority,
	} {
		if got[name] != want {
			t.Errorf("%s of the command holds:\n%s\nwant:\n%s", name, got[name], want)
		}
	}
	if _, ok := got["npm_config_cafile"]; ok {
		t.Error("npm was given a cafile, and the user had none")
	}
	// The wrapper changed the environment of the command, not its own.
	for name, want := range map[string]string{"SSL_CERT_FILE": f.roots, "REQUESTS_CA_BUNDLE": corp, "HTTPS_PROXY": "", "HTTP_PROXY": "", "NO_PROXY": ""} {
		if v := os.Getenv(name); v != want {
			t.Errorf("%s of the wrapper is %q after the command; want %q", name, v, want)
		}
	}
}

// A cafile in .npmrc keeps working: npm is given that file with the
// authority added, under the variable that wins over .npmrc.
func TestWrapBehindProxyKeepsTheCafileOfNpmrc(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	registryPEM, _ := os.ReadFile(f.roots)
	home := os.Getenv("HOME")
	cafile := filepath.Join(home, "npm-roots.pem")
	if err := os.WriteFile(cafile, append([]byte("the cafile of .npmrc\n"), registryPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".npmrc"), []byte("cafile=~/npm-roots.pem\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dump := t.TempDir()
	t.Setenv("FASTVULN_TEST_DUMP", dump)
	if code, stdout, stderr := f.npx("/lodash"); code != 0 || stderr != "" {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	data, err := os.ReadFile(filepath.Join(dump, "npm_config_cafile"))
	if err != nil {
		t.Fatalf("npm was given no cafile: %v", err)
	}
	if !strings.HasPrefix(string(data), "the cafile of .npmrc\n") || strings.Count(string(data), "BEGIN CERTIFICATE") != 2 {
		t.Errorf("npm_config_cafile of the command holds:\n%s\nwant the cafile of .npmrc and the authority", data)
	}
}

// userProxy is the proxy the user already had: it tunnels CONNECT for a
// client that sends credentials, and counts.
type userProxy struct {
	addr     string
	tunnels  atomic.Int32
	mu       sync.Mutex
	sawCreds []string
}

func newUserProxy(t *testing.T) *userProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	u := &userProxy{addr: ln.Addr().String()}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
					return
				}
				u.mu.Lock()
				u.sawCreds = append(u.sawCreds, req.Header.Get("Proxy-Authorization"))
				u.mu.Unlock()
				remote, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer remote.Close()
				u.tunnels.Add(1)
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(remote, br); _ = remote.Close() }()
				_, _ = io.Copy(conn, remote)
			}()
		}
	}()
	return u
}

// A proxy and a NO_PROXY of the user keep their meaning: the install proxy
// goes out through the first, and a host of the second is still reached
// directly by the command, past both.
func TestWrapBehindProxyKeepsTheUsersProxy(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	corp := newUserProxy(t)
	var direct atomic.Int32
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		direct.Add(1)
		// A request that came through a proxy says so.
		_, _ = io.WriteString(w, "internal host, via="+r.Header.Get("Via")+r.Header.Get("X-Forwarded-For"))
	}))
	t.Cleanup(internal.Close)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(internal.URL, "http://"))
	t.Setenv("HTTPS_PROXY", "http://corp-user:corp-password@"+corp.addr)
	t.Setenv("NO_PROXY", "localhost")
	t.Setenv("FASTVULN_PROXY_DEBUG", "1")

	var out, errOut bytes.Buffer
	code := wrapAs("npx", "npx", "", []string{f.url + "/lodash/-/lodash-4.17.21.tgz", f.url + "/evil/-/evil-1.0.0.tgz", "http://localhost:" + port + "/x"}, nil, &out, &errOut)
	stdout, stderr := out.String(), errOut.String()
	if code != fastvuln.ExitFindings || !strings.Contains(stdout, "200 content of /lodash/-/lodash-4.17.21.tgz") || !strings.Contains(stdout, "403 ") {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	// The clean download left through the proxy of the user, with the
	// credentials of the user; the refused one never left.
	if corp.tunnels.Load() != 1 {
		t.Errorf("%d tunnels through the proxy of the user; want 1", corp.tunnels.Load())
	}
	corp.mu.Lock()
	if len(corp.sawCreds) != 1 || !strings.HasPrefix(corp.sawCreds[0], "Basic ") {
		t.Errorf("the proxy of the user was sent %q", corp.sawCreds)
	}
	corp.mu.Unlock()
	// The command was pointed at the install proxy, not at the user's.
	if strings.Contains(stdout, corp.addr) || !strings.Contains(stdout, "same-proxy true") {
		t.Errorf("the tool saw:\n%s", stdout)
	}
	// NO_PROXY=localhost: kept as it was, and the request went straight to
	// the host.
	if !strings.Contains(stdout, `noproxy "localhost"`) || !strings.Contains(stdout, "200 internal host, via=\n") || direct.Load() != 1 {
		t.Errorf("the host of NO_PROXY was not reached directly (%d requests):\n%s", direct.Load(), stdout)
	}
	if strings.Contains(stderr, "localhost") {
		t.Errorf("the install proxy saw the request to a host of NO_PROXY:\n%s", stderr)
	}
	// The debug lines never hold a secret: not the one of the install
	// proxy, not the password of the user's.
	_, secret, _ := strings.Cut(stdout, "active http://fastvuln:")
	secret, _, found := strings.Cut(secret, "@")
	if !found || len(secret) != 32 {
		t.Fatalf("the command was not given a proxy URL with a secret:\n%s", stdout)
	}
	if strings.Contains(stderr, "corp-password") || strings.Contains(stderr, secret) {
		t.Errorf("a secret is in the debug output:\n%s", stderr)
	}
	if !strings.Contains(stderr, "fastvuln proxy: allow GET") || !strings.Contains(stderr, "fastvuln proxy: refuse GET") {
		t.Errorf("no debug output to look for secrets in:\n%s", stderr)
	}
}

// Not seen: a program that does not read the proxy variables, or unsets
// them, connects straight to the registry. The proxy cannot refuse what
// never reaches it, and the command ends clean.
func TestWrapBehindProxyDoesNotSeeAToolThatIgnoresIt(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	t.Setenv("FASTVULN_TEST_DIRECT", "1")
	code, stdout, stderr := f.npx("/evil/-/evil-1.0.0.tgz")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "200 content of /evil/-/evil-1.0.0.tgz") {
		t.Errorf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if got := f.asked(); len(got) != 1 {
		t.Errorf("the registry was asked for %v", got)
	}
}

func TestWrapBehindProxyKeepsEffectiveBuiltinNpmCA(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	// The paired npm reports the effective cafile from its builtin layer.
	// None of the wrapper's environment or project files name this file.
	t.Setenv("FASTVULN_TEST_EFFECTIVE_NPM_CAFILE", f.roots)
	dump := t.TempDir()
	t.Setenv("FASTVULN_TEST_DUMP", dump)
	if code, _, stderr := f.npx("/lodash"); code != 0 {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	data, err := os.ReadFile(filepath.Join(dump, "npm_config_cafile"))
	if err != nil || strings.Count(string(data), "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("npm did not retain its effective CA file: %v, %q", err, data)
	}
}

func TestWrapBehindProxyCannotGuessMissingNpmSettings(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	npm := filepath.Join(os.Getenv("PATH"), "npm")
	if err := os.WriteFile(npm, []byte("#!/bin/sh\nprintf '{}\\n'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if code, out, stderr := f.npx("/lodash"); code != fastvuln.ExitNoAnswer || out != "" ||
		!strings.Contains(stderr, "cannot interpret the effective npm TLS configuration") || len(f.asked()) != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q, registry requests %v", code, out, stderr, f.asked())
	}
}
