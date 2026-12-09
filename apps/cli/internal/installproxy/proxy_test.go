package installproxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const blocked = "fastvuln blocked the install:\n  malicious package in evil@1.0.0: MAL-1 https://osv.dev/vulnerability/MAL-1"

// registry is a stand-in for a package registry: it serves every path, says
// which paths it was asked for, and echoes what a test wants to see of the
// request.
type registry struct {
	*httptest.Server
	mu       sync.Mutex
	seen     []string
	requests []string          // host and path of each request
	redirect map[string]string // path to Location
	body     map[string]string // path to what is served there
	// release, when set, holds the second half of every body until closed.
	release chan struct{}
}

func (r *registry) paths() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}

// asked are the requests seen, as host and path.
func (r *registry) asked() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.requests...)
}

func (r *registry) redirects(path, to string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.redirect == nil {
		r.redirect = map[string]string{}
	}
	r.redirect[path] = to
}

func (r *registry) serves(path, body string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.body == nil {
		r.body = map[string]string{}
	}
	r.body[path] = body
}

func (r *registry) handler(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.seen = append(r.seen, req.URL.EscapedPath())
	r.requests = append(r.requests, req.Host+req.URL.EscapedPath())
	to, redirected := r.redirect[req.URL.Path]
	body, fixed := r.body[req.URL.Path]
	r.mu.Unlock()
	if redirected {
		http.Redirect(w, req, to, http.StatusFound)
		return
	}
	w.Header().Set("X-Seen-Proxy-Authorization", req.Header.Get("Proxy-Authorization"))
	if fixed {
		_, _ = io.WriteString(w, body)
		return
	}
	w.Header().Set("X-Seen-Authorization", req.Header.Get("Authorization"))
	w.Header().Set("X-Seen-Host", req.Host)
	w.Header().Set("X-Seen-Accept-Encoding", req.Header.Get("Accept-Encoding"))
	w.Header().Set("X-Seen-Forwarded-For", req.Header.Get("X-Forwarded-For"))
	w.Header().Set("X-Seen-Query", req.URL.RawQuery)
	_, _ = io.WriteString(w, "first half;")
	if r.release != nil {
		w.(http.Flusher).Flush()
		<-r.release
	}
	_, _ = io.WriteString(w, "second half of "+req.URL.Path)
}

func newRegistry(t *testing.T, secure bool) *registry {
	t.Helper()
	r := &registry{}
	if secure {
		r.Server = httptest.NewTLSServer(http.HandlerFunc(r.handler))
	} else {
		r.Server = httptest.NewServer(http.HandlerFunc(r.handler))
	}
	t.Cleanup(r.Close)
	return r
}

// newNamedRegistry is a TLS registry whose certificate is for names (DNS
// names or addresses), the way a real one has a certificate for its own
// name. A proxy reaches it with dialTo, whatever the name.
func newNamedRegistry(t *testing.T, names ...string) *registry {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	r := &registry{}
	r.Server = httptest.NewUnstartedServer(http.HandlerFunc(r.handler))
	r.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	r.StartTLS()
	t.Cleanup(r.Close)
	return r
}

// port is the port the registry listens on.
func (r *registry) port(t *testing.T) string {
	t.Helper()
	return r.host(t).Port
}

// dialTo connects to the registry whatever host is asked for: the name
// resolution of a test.
func dialTo(r *registry) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, r.Listener.Addr().String())
	}
}

// credentials is the Proxy-Authorization a client of p sends.
func credentials(p *Proxy) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(proxyUser+":"+p.token))
}

// rawConnect asks the proxy for a tunnel to target over a connection of its
// own and returns the answer; auth is the Proxy-Authorization to send, ""
// for none. The caller closes the connection.
func rawConnect(t *testing.T, p *Proxy, target, auth string) (net.Conn, *http.Response) {
	t.Helper()
	conn, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if auth != "" {
		req += "Proxy-Authorization: " + auth + "\r\n"
	}
	if _, err := io.WriteString(conn, req+"\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT %s: %v", target, err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	return conn, resp
}

func (r *registry) host(t *testing.T) Host {
	t.Helper()
	u, err := url.Parse(r.URL)
	if err != nil {
		t.Fatal(err)
	}
	return Host{Name: u.Hostname(), Port: u.Port(), Kind: KindAny}
}

// roots trusts the certificates of the given registries, as the system
// roots trust a real one.
func roots(regs ...*registry) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, r := range regs {
		pool.AddCert(r.Certificate())
	}
	return pool
}

// decider refuses evil and counts what it was asked.
type decider struct {
	mu    sync.Mutex
	asked [][]Artifact
	err   error
}

func (d *decider) decide(_ context.Context, candidates []Artifact) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked = append(d.asked, candidates)
	if d.err != nil {
		return "", d.err
	}
	for _, c := range candidates {
		if c.Name == "evil" {
			return blocked, nil
		}
	}
	return "", nil
}

func (d *decider) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.asked)
}

func start(t *testing.T, cfg Config) *Proxy {
	t.Helper()
	p, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// client is a package manager behind the proxy: it trusts the proxy's
// authority, plus extra (the roots a real client already has).
func client(t *testing.T, p *Proxy, extra ...*registry) *http.Client {
	t.Helper()
	pool := roots(extra...)
	if !pool.AppendCertsFromPEM(p.Authority().CertPEM()) {
		t.Fatal("authority PEM")
	}
	proxyURL, err := url.Parse(p.URL())
	if err != nil {
		t.Fatal(err)
	}
	// DisableCompression: this client asks for no encoding, so a test sees
	// whether the proxy adds one.
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool}, DisableCompression: true}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

func get(t *testing.T, c *http.Client, rawURL string, header ...string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("GET %s: body: %v", rawURL, err)
	}
	return resp, string(body)
}

func issuer(resp *http.Response) string {
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return ""
	}
	return resp.TLS.PeerCertificates[0].Issuer.CommonName
}

func TestAllowedArtifactStreamsThrough(t *testing.T) {
	reg := newRegistry(t, true)
	reg.release = make(chan struct{})
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	c := client(t, p)

	req, _ := http.NewRequest(http.MethodGet, reg.URL+"/npm/@scope/clean/-/clean-1.2.3.tgz?sig=abc", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	// The first half arrives while the registry still holds the second:
	// the proxy does not wait for the whole body.
	first := make([]byte, len("first half;"))
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "first half;" {
		t.Fatalf("first half: %q, %v", first, err)
	}
	close(reg.release)
	rest, err := io.ReadAll(resp.Body)
	if err != nil || string(rest) != "second half of /npm/@scope/clean/-/clean-1.2.3.tgz" {
		t.Fatalf("rest: %q, %v", rest, err)
	}

	if !strings.Contains(issuer(resp), "fastvuln install proxy") {
		t.Errorf("the certificate came from %q: the request was not intercepted", issuer(resp))
	}
	for name, want := range map[string]string{
		"X-Seen-Authorization":   "Bearer secret-token",
		"X-Seen-Host":            strings.TrimPrefix(reg.URL, "https://"),
		"X-Seen-Accept-Encoding": "", // none sent, none added
		"X-Seen-Forwarded-For":   "203.0.113.9",
		"X-Seen-Query":           "sig=abc",
	} {
		if got := resp.Header.Get(name); got != want {
			t.Errorf("%s = %q; want %q", name, got, want)
		}
	}
	if len(d.asked) != 1 || len(d.asked[0]) != 1 || d.asked[0][0] != npm("@scope/clean", "1.2.3") {
		t.Errorf("decided on %+v", d.asked)
	}
	if len(p.Refusals()) != 0 {
		t.Errorf("refusals %+v", p.Refusals())
	}
}

func TestDeniedArtifactIsRefusedAndRecorded(t *testing.T) {
	reg := newRegistry(t, true)
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	c := client(t, p)

	resp, body := get(t, c, reg.URL+"/npm/evil/-/evil-1.0.0.tgz?sig=secret")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, body %q", resp.StatusCode, body)
	}
	// npm prints the "error" of a JSON body.
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" || !strings.Contains(body, `"error":"fastvuln blocked the install:\n  malicious package in evil@1.0.0`) {
		t.Errorf("npm body (%s): %q", ct, body)
	}
	// A wheel is refused in plain text, by its file name alone.
	resp, body = get(t, c, reg.URL+"/files/ab/cd/Evil-1.0.0-py3-none-any.whl")
	if resp.StatusCode != http.StatusForbidden || body != blocked+"\n" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Errorf("wheel: status %d (%s) body %q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	// A source distribution is refused when any reading of its name is.
	resp, _ = get(t, c, reg.URL+"/files/evil-1.0-2.tar.gz")
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("sdist: status %d", resp.StatusCode)
	}
	// Metadata is not the package.
	if resp, _ = get(t, c, reg.URL+"/files/ab/cd/Evil-1.0.0-py3-none-any.whl.metadata"); resp.StatusCode != http.StatusOK {
		t.Errorf("metadata: status %d", resp.StatusCode)
	}
	// Neither is the packument.
	if resp, _ = get(t, c, reg.URL+"/npm/evil"); resp.StatusCode != http.StatusOK {
		t.Errorf("packument: status %d", resp.StatusCode)
	}

	if got := reg.paths(); len(got) != 2 || got[0] != "/files/ab/cd/Evil-1.0.0-py3-none-any.whl.metadata" || got[1] != "/npm/evil" {
		t.Errorf("the registry was asked for %v: a refused download must not reach it", got)
	}
	refusals := p.Refusals()
	if len(refusals) != 3 {
		t.Fatalf("recorded %d refusals: %+v", len(refusals), refusals)
	}
	if r := refusals[0]; r.Reason != blocked || r.URL != reg.URL+"/npm/evil/-/evil-1.0.0.tgz" || r.Artifacts[0] != npm("evil", "1.0.0") {
		t.Errorf("refusal %+v", r)
	}
	if strings.Contains(refusals[0].URL, "secret") {
		t.Errorf("the query string was recorded: %s", refusals[0].URL)
	}
}

func TestUnreadablePathsAreRefused(t *testing.T) {
	reg := newRegistry(t, true)
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	c := client(t, p)
	for _, path := range []string{
		"/npm/clean/-/../../evil/-/evil-1.0.0.tgz",
		"/npm/clean/-/%2e%2e/%2e%2e/evil/-/evil-1.0.0.tgz",
		"/npm/@scope%252fevil/-/evil-1.0.0.tgz",
		"/npm/clean/-/other-1.0.0.tgz",
		"/files/evil-1.0.whl",
	} {
		// Opaque keeps the path as written: a client library would clean it.
		req, _ := http.NewRequest(http.MethodGet, reg.URL, nil)
		req.URL.Opaque = "//" + req.URL.Host + path
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "cannot tell which package version") {
			t.Errorf("%s: status %d body %q", path, resp.StatusCode, body)
		}
	}
	if got := reg.paths(); len(got) != 0 {
		t.Errorf("the registry was asked for %v", got)
	}
	if d.count() != 0 || len(p.Refusals()) != 5 {
		t.Errorf("decided %d times, recorded %d refusals", d.count(), len(p.Refusals()))
	}
}

func TestDeciderErrorRefuses(t *testing.T) {
	reg := newRegistry(t, true)
	d := &decider{err: errors.New("database unreadable")}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	resp, body := get(t, client(t, p), reg.URL+"/npm/clean/-/clean-1.0.0.tgz")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "cannot check clean@1.0.0: database unreadable") {
		t.Fatalf("status %d body %q: an error deciding must refuse", resp.StatusCode, body)
	}
	if len(reg.paths()) != 0 || len(p.Refusals()) != 1 {
		t.Errorf("registry asked %v, refusals %+v", reg.paths(), p.Refusals())
	}
}

func TestOtherHostsAreTunnelledUntouched(t *testing.T) {
	intercepted, other := newRegistry(t, true), newRegistry(t, true)
	d := &decider{}
	p := start(t, Config{Hosts: []Host{intercepted.host(t)}, Decide: d.decide, Roots: roots(intercepted)})
	// The client knows the real certificate of the other host, as it would
	// from its system roots.
	c := client(t, p, other)

	resp, body := get(t, c, other.URL+"/npm/evil/-/evil-1.0.0.tgz")
	if resp.StatusCode != http.StatusOK || !strings.HasSuffix(body, "second half of /npm/evil/-/evil-1.0.0.tgz") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if !resp.TLS.PeerCertificates[0].Equal(other.Certificate()) {
		t.Errorf("the client saw a certificate from %q, not the host's own: the tunnel is not blind", issuer(resp))
	}
	if d.count() != 0 || len(p.Refusals()) != 0 {
		t.Errorf("the proxy decided on a host it does not intercept (%d decisions)", d.count())
	}

	// A client that does not have the host's certificate fails: the proxy
	// cannot stand in for a host outside its name constraints.
	if _, err := client(t, p).Get(other.URL + "/x"); err == nil {
		t.Error("a host that is not intercepted was served under the proxy's authority")
	}
}

func TestPlainHTTPRegistry(t *testing.T) {
	reg, other := newRegistry(t, false), newRegistry(t, false)
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide})
	c := client(t, p)

	if resp, body := get(t, c, reg.URL+"/npm/clean/-/clean-1.0.0.tgz"); resp.StatusCode != http.StatusOK || !strings.HasSuffix(body, "clean-1.0.0.tgz") {
		t.Errorf("clean: status %d body %q", resp.StatusCode, body)
	}
	if resp, body := get(t, c, reg.URL+"/npm/evil/-/evil-1.0.0.tgz"); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "malicious package in evil@1.0.0") {
		t.Errorf("evil: status %d body %q", resp.StatusCode, body)
	}
	// Another plain host is forwarded without a decision.
	if resp, _ := get(t, c, other.URL+"/npm/evil/-/evil-1.0.0.tgz"); resp.StatusCode != http.StatusOK {
		t.Errorf("other host: status %d", resp.StatusCode)
	}
	if d.count() != 2 || len(p.Refusals()) != 1 || len(reg.paths()) != 1 {
		t.Errorf("decisions %d, refusals %d, registry asked %v", d.count(), len(p.Refusals()), reg.paths())
	}
	// A request that is not a proxy request has nowhere to go.
	req, _ := http.NewRequest(http.MethodGet, "http://"+p.Addr()+"/npm/clean", nil)
	req.Header.Set("Proxy-Authorization", credentials(p))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a direct request: status %d", resp.StatusCode)
	}
}

func TestUpstreamCertificateErrorsFail(t *testing.T) {
	reg := newRegistry(t, true)
	d := &decider{}
	// The proxy trusts no root that signed the registry's certificate.
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: x509.NewCertPool()})
	resp, body := get(t, client(t, p), reg.URL+"/npm/clean/-/clean-1.0.0.tgz")
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "certificate") {
		t.Fatalf("status %d body %q: a registry certificate the proxy cannot verify must fail", resp.StatusCode, body)
	}
	if len(reg.paths()) != 0 {
		t.Errorf("the registry was asked for %v over a connection that failed verification", reg.paths())
	}
}

func TestClientThatDoesNotTrustTheAuthorityFails(t *testing.T) {
	reg := newRegistry(t, true)
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	proxyURL, _ := url.Parse(p.URL())
	// It trusts the registry's real certificate only.
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: roots(reg)}}
	defer tr.CloseIdleConnections()
	if _, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(reg.URL + "/npm/clean/-/clean-1.0.0.tgz"); err == nil {
		t.Fatal("the request went through without trusting the authority")
	}
	if len(reg.paths()) != 0 || d.count() != 0 {
		t.Errorf("registry asked %v, %d decisions", reg.paths(), d.count())
	}
}

// The tunnel says where a request goes; a Host header naming another site
// must not move it.
func TestHostHeaderDoesNotRedirect(t *testing.T) {
	reg := newRegistry(t, true)
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	req, _ := http.NewRequest(http.MethodGet, reg.URL+"/npm/clean", nil)
	req.Host = "elsewhere.example"
	resp, err := client(t, p).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := resp.Header.Get("X-Seen-Host"); got != strings.TrimPrefix(reg.URL, "https://") {
		t.Errorf("the registry was asked as %q", got)
	}
}

// corporateProxy is the proxy a user already has: it tunnels CONNECT and
// counts them.
func corporateProxy(t *testing.T) (proxyURL *url.URL, connects *atomic.Int32) {
	t.Helper()
	connects = &atomic.Int32{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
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
				if err != nil || req.Method != http.MethodConnect || req.Header.Get("Proxy-Authorization") == "" {
					_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
					return
				}
				remote, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer remote.Close()
				connects.Add(1)
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(remote, br); _ = remote.Close() }()
				_, _ = io.Copy(conn, remote)
			}()
		}
	}()
	proxyURL, _ = url.Parse("http://user:pw@" + ln.Addr().String())
	return proxyURL, connects
}

func TestChainsThroughTheUsersProxy(t *testing.T) {
	intercepted, other := newRegistry(t, true), newRegistry(t, true)
	corp, connects := corporateProxy(t)
	d := &decider{}
	p := start(t, Config{
		Hosts:    []Host{intercepted.host(t)},
		Decide:   d.decide,
		Roots:    roots(intercepted),
		Upstream: func(string, string) *url.URL { return corp },
	})
	c := client(t, p, other)
	if resp, _ := get(t, c, intercepted.URL+"/npm/clean/-/clean-1.0.0.tgz"); resp.StatusCode != http.StatusOK {
		t.Fatalf("intercepted host: status %d", resp.StatusCode)
	}
	if connects.Load() != 1 {
		t.Errorf("the intercepted request made %d tunnels through the user's proxy; want 1", connects.Load())
	}
	resp, _ := get(t, c, other.URL+"/x")
	if resp.StatusCode != http.StatusOK || !resp.TLS.PeerCertificates[0].Equal(other.Certificate()) {
		t.Fatalf("tunnelled host: status %d, certificate from %q", resp.StatusCode, issuer(resp))
	}
	if connects.Load() != 2 {
		t.Errorf("the blind tunnel did not go through the user's proxy (%d tunnels)", connects.Load())
	}
	if resp, _ := get(t, c, intercepted.URL+"/npm/evil/-/evil-1.0.0.tgz"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("evil: status %d", resp.StatusCode)
	}
}

func TestRegistryAndBlindTunnelsKeepPortSpecificNoProxy(t *testing.T) {
	intercepted, bypass, other := newRegistry(t, true), newRegistry(t, true), newRegistry(t, true)
	corp, connects := corporateProxy(t)
	via, err := UpstreamProxy(Env{"HTTPS_PROXY=" + corp.String(), "NO_PROXY=" + strings.TrimPrefix(bypass.URL, "https://")}, ToolConfig{})
	if err != nil {
		t.Fatal(err)
	}
	d := &decider{}
	p := start(t, Config{Hosts: []Host{intercepted.host(t)}, Decide: d.decide, Roots: roots(intercepted), Upstream: via})
	c := client(t, p, bypass, other)
	for _, reg := range []*registry{bypass, intercepted, other} {
		if resp, _ := get(t, c, reg.URL+"/npm/clean/-/clean-1.0.0.tgz"); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", reg.URL, resp.StatusCode)
		}
	}
	if n := connects.Load(); n != 2 {
		t.Errorf("got %d upstream proxy tunnels; want one intercepted and one blind", n)
	}
}

// The proxy of the user is never this proxy itself: a request sent there
// would come back for ever. It can only happen when a stale proxy variable
// names the port this proxy was then given.
func TestUpstreamIsNeverTheProxyItself(t *testing.T) {
	reg := newRegistry(t, true)
	d := &decider{}
	var self atomic.Pointer[url.URL]
	p := start(t, Config{
		Hosts:    []Host{reg.host(t)},
		Decide:   d.decide,
		Roots:    roots(reg),
		Upstream: func(string, string) *url.URL { return self.Load() },
	})
	own, err := url.Parse(p.URL())
	if err != nil {
		t.Fatal(err)
	}
	self.Store(own)
	if resp, _ := get(t, client(t, p), reg.URL+"/npm/clean/-/clean-1.0.0.tgz"); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := reg.paths(); len(got) != 1 || d.count() != 1 {
		t.Errorf("the registry saw %v after %d decisions; want one request, decided once", got, d.count())
	}
}

func TestCloseEndsEverything(t *testing.T) {
	reg := newRegistry(t, true)
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	c := client(t, p)
	if resp, _ := get(t, c, reg.URL+"/npm/clean"); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(reg.URL + "/npm/clean"); err == nil {
		t.Error("a request went through a closed proxy")
	}
	if len(p.Refusals()) != 0 {
		t.Errorf("refusals %+v", p.Refusals())
	}
}

func TestParseHosts(t *testing.T) {
	hosts, err := ParseHosts(" npm=npm.Example.com , npm=127.0.0.1:4873, pypi=pkgs.example.org, pypi=[::1]:8080 ,,npm=registry.example.")
	if err != nil {
		t.Fatal(err)
	}
	want := []Host{{Name: "npm.example.com", Kind: KindNpm}, {Name: "127.0.0.1", Port: "4873", Kind: KindNpm}, {Name: "pkgs.example.org", Kind: KindPyPI}, {Name: "::1", Port: "8080", Kind: KindPyPI}, {Name: "registry.example", Kind: KindNpm}}
	if len(hosts) != len(want) {
		t.Fatalf("hosts %+v", hosts)
	}
	for i := range want {
		if hosts[i] != want[i] {
			t.Errorf("host %d = %+v; want %+v", i, hosts[i], want[i])
		}
	}
	for _, bad := range []string{"npm=*.example.org", "pypi=a b", "pypi=http://", "npm=x:65536", "npm=x:", "gem=x"} {
		if _, err := ParseHosts(bad); err == nil {
			t.Errorf("ParseHosts(%q) was accepted", bad)
		}
	}
	if hosts, err := ParseHosts(""); err != nil || len(hosts) != 0 {
		t.Errorf("empty list: %+v, %v", hosts, err)
	}
}

func TestAddedHostsRequireAnEcosystem(t *testing.T) {
	if _, err := ParseHosts("mirror.example.org"); err == nil {
		t.Fatal("untyped mirror was accepted")
	}
	for _, list := range []string{"npm=mirror.example.org,pypi=mirror.example.org:443", "pypi=registry.npmjs.org:8443"} {
		if _, err := ParseHosts(list); err == nil {
			t.Errorf("conflicting ecosystems in %q were accepted", list)
		}
	}
	hosts, err := ParseHosts("npm=mirror.example.org,pypi=files.example.org:443")
	if err != nil || len(hosts) != 2 || hosts[0].Kind != KindNpm || hosts[1].Kind != KindPyPI {
		t.Fatalf("hosts %+v, error %v", hosts, err)
	}
	if class, candidates := Classify(hosts[0].Kind, "/files/pkg-1.0.0.tgz"); class != Ambiguous || len(candidates) != 0 {
		t.Fatalf("unexpected npm mirror path gave %v, %v", class, candidates)
	}
}

// A name written with its root dot is the same host: it must not be a way
// around the proxy.
func TestMatchNormalisesTheHost(t *testing.T) {
	p := &Proxy{cfg: Config{Hosts: []Host{{Name: "registry.npmjs.org", Kind: KindNpm}, {Name: "127.0.0.1", Port: "4873"}}}}
	for _, tc := range []struct {
		name, port string
		want       bool
	}{
		{"registry.npmjs.org", "443", true},
		{"Registry.NPMJS.org.", "443", true},
		{"registry.npmjs.org", "8443", true},
		{"npmjs.org", "443", false},
		{"127.0.0.1", "4873", true},
		{"127.0.0.1", "4874", false},
	} {
		if got := p.match(tc.name, tc.port) != nil; got != tc.want {
			t.Errorf("match(%q, %q) = %v; want %v", tc.name, tc.port, got, tc.want)
		}
	}
}

func TestJudgedRedirectRequiresRecognizedDestination(t *testing.T) {
	reg := newRegistry(t, true)
	from, opaque := "/one/clean/-/clean-1.0.0.tgz", "/opaque"
	reg.redirects(from, opaque)
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	resp, _ := get(t, client(t, p), reg.URL+from)
	if refs := p.Refusals(); resp.StatusCode != http.StatusForbidden || len(refs) != 1 || !refs[0].NoAnswer || len(reg.paths()) != 1 {
		t.Fatalf("status %d, refusals %+v, paths %v", resp.StatusCode, refs, reg.paths())
	}
}

func TestIdleResponseBodyRecordsTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, path, upgrade string
		wantRefusal         bool
	}{
		{"judged", "/clean/-/clean-1.0.0.tgz", "", true},
		{"declined upgrade", "/clean/-/clean-1.0.0.tgz", "demo", true},
		{"metadata", "/clean", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := newRegistry(t, true)
			reg.release = make(chan struct{})
			defer close(reg.release)
			d := &decider{}
			p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg), upstreamTimeout: 150 * time.Millisecond})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, reg.URL+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.upgrade != "" {
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", tc.upgrade)
			}
			resp, err := client(t, p).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			data, err := io.ReadAll(resp.Body)
			refs := p.Refusals()
			if string(data) != "first half;" || err == nil || ctx.Err() != nil {
				t.Fatalf("data %q, error %v, context %v, refusals %+v", data, err, ctx.Err(), refs)
			}
			if tc.wantRefusal {
				if len(refs) != 1 || !refs[0].NoAnswer || !strings.Contains(refs[0].Reason, "idle timeout") {
					t.Fatalf("want one no-answer timeout, got %+v", refs)
				}
			} else if len(refs) != 0 {
				t.Fatalf("metadata timeout changed the verdict: %+v", refs)
			}
		})
	}
}

func TestActiveResponseBodyOutlivesIdleBudget(t *testing.T) {
	const timeout = 400 * time.Millisecond
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 6 {
			_, _ = io.WriteString(w, "chunk\n")
			w.(http.Flusher).Flush()
			select {
			case <-time.After(timeout / 4):
			case <-r.Context().Done():
				return
			}
		}
	}))
	t.Cleanup(reg.Close)
	u, err := url.Parse(reg.URL)
	if err != nil {
		t.Fatal(err)
	}
	d := &decider{}
	p := start(t, Config{Hosts: []Host{{Name: u.Hostname(), Port: u.Port(), Kind: KindNpm}}, Decide: d.decide, upstreamTimeout: timeout})
	resp, body := get(t, client(t, p), reg.URL+"/clean/-/clean-1.0.0.tgz")
	if resp.StatusCode != http.StatusOK || body != strings.Repeat("chunk\n", 6) || len(p.Refusals()) != 0 {
		t.Fatalf("status %d, body %q, refusals %+v", resp.StatusCode, body, p.Refusals())
	}
}

func TestPipBypassKeepsOnlyClientPorts(t *testing.T) {
	const host = "mirror.example"
	for _, tc := range []struct {
		name, urlPort, rulePort string
		intercept, direct       bool
	}{
		{"intercepted explicit default", ":443", ":443", true, true},
		{"intercepted implicit default", "", ":443", true, false},
		{"intercepted non-default", ":8443", ":8443", true, true},
		{"blind implicit default", "", ":443", false, false},
		{"blind explicit default is indistinguishable", ":443", ":443", false, false},
		{"blind non-default", ":8443", ":8443", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := newNamedRegistry(t, host)
			hosts := DefaultHosts()
			if tc.intercept {
				hosts = []Host{{Name: host, Kind: KindNpm}}
			}
			via, err := UpstreamProxy(Env{"HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=" + host + tc.rulePort}, (Settings{}).For("pip"))
			if err != nil {
				t.Fatal(err)
			}
			var got atomic.Pointer[string]
			d := &decider{}
			p := start(t, Config{Hosts: hosts, Decide: d.decide, Roots: roots(reg), dial: dialTo(reg), Upstream: func(scheme, authority string) *url.URL {
				got.Store(&authority)
				// The routing choice is asserted below. All sockets in this
				// test go to the same loopback fake.
				return nil
			}})
			resp, _ := get(t, client(t, p, reg), "https://"+host+tc.urlPort+"/pkg")
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d", resp.StatusCode)
			}
			authority := got.Load()
			if authority == nil {
				t.Fatal("no upstream authority was matched")
			}
			if direct := via("https", *authority) == nil; direct != tc.direct {
				t.Fatalf("bypass authority %q: direct %v, want %v", *authority, direct, tc.direct)
			}
		})
	}
}
