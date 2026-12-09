package installproxy

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// via is a client that reaches the proxy with the given user and password
// ("" and "": no credentials) and trusts the authority.
func via(t *testing.T, p *Proxy, user, password string) *http.Client {
	t.Helper()
	proxyURL := &url.URL{Scheme: "http", Host: p.Addr()}
	if user != "" || password != "" {
		proxyURL.User = url.UserPassword(user, password)
	}
	pool := roots()
	pool.AppendCertsFromPEM(p.Authority().CertPEM())
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

// Loopback is not authentication: every process of the machine can connect
// to the port. Only the command the proxy was started for has its secret.
func TestProxyWantsItsSecret(t *testing.T) {
	secure, plain, other := newRegistry(t, true), newRegistry(t, false), newRegistry(t, true)
	corp, connects := corporateProxy(t)
	d := &decider{}
	p := start(t, Config{
		Hosts:  []Host{secure.host(t), plain.host(t)},
		Decide: d.decide,
		Roots:  roots(secure),
		// The proxy of the user, with credentials of the user: what a
		// stranger must not get the use of.
		Upstream: func(scheme, _ string) *url.URL {
			if scheme == "https" {
				return corp
			}
			return nil
		},
	})
	if len(p.token) != 32 || !strings.Contains(p.URL(), "http://fastvuln:"+p.token+"@127.0.0.1:") {
		t.Fatalf("the proxy URL does not carry a 128-bit secret: %d characters", len(p.token))
	}

	strangers := map[string]*http.Client{
		"no credentials":       via(t, p, "", ""),
		"a wrong password":     via(t, p, proxyUser, strings.Repeat("0", 32)),
		"the secret as a user": via(t, p, p.token, "x"),
		"an empty password":    via(t, p, proxyUser, ""),
	}
	for name, c := range strangers {
		// Plain HTTP: the request itself goes to the proxy.
		resp, err := c.Get(plain.URL + "/npm/clean/-/clean-1.0.0.tgz")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired || !strings.HasPrefix(resp.Header.Get("Proxy-Authenticate"), "Basic ") {
			t.Errorf("%s, plain HTTP: status %d, Proxy-Authenticate %q; want 407 and Basic", name, resp.StatusCode, resp.Header.Get("Proxy-Authenticate"))
		}
		// HTTPS: a tunnel is asked for first, to an intercepted host and to
		// any other one.
		for _, target := range []string{secure.URL, other.URL} {
			if resp, err := c.Get(target + "/npm/clean/-/clean-1.0.0.tgz"); err == nil {
				_ = resp.Body.Close()
				t.Errorf("%s: a tunnel to %s was opened", name, target)
			} else if !strings.Contains(err.Error(), "Proxy Authentication Required") {
				t.Errorf("%s: tunnel to %s failed with %v; want 407", name, target, err)
			}
		}
	}
	// A scheme that is not Basic, and the right secret in the wrong header.
	for name, header := range map[string][2]string{
		"Bearer":        {"Proxy-Authorization", "Bearer " + p.token},
		"Authorization": {"Authorization", credentials(p)},
	} {
		req, _ := http.NewRequest(http.MethodGet, plain.URL+"/npm/clean", nil)
		req.Header.Set(header[0], header[1])
		resp, err := via(t, p, "", "").Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("%s: status %d; want 407", name, resp.StatusCode)
		}
	}
	if n := len(secure.paths()) + len(plain.paths()) + len(other.paths()); n != 0 || d.count() != 0 || connects.Load() != 0 {
		t.Fatalf("without the secret: %d requests reached a host, %d decisions, %d tunnels through the proxy of the user; want none", n, d.count(), connects.Load())
	}

	// With it, everything works, and the secret stops at the proxy.
	c := client(t, p, other)
	for _, target := range []string{plain.URL, secure.URL, other.URL} {
		resp, _ := get(t, c, target+"/npm/clean/-/clean-1.0.0.tgz")
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s with the secret: status %d", target, resp.StatusCode)
		}
		if got := resp.Header.Get("X-Seen-Proxy-Authorization"); got != "" {
			t.Errorf("%s was sent the credentials of the proxy: %q", target, got)
		}
	}
}

func TestTwoProxiesDoNotShareASecret(t *testing.T) {
	reg := newRegistry(t, true)
	d := &decider{}
	a := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	b := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg)})
	if a.token == b.token {
		t.Fatal("two proxies have the same secret")
	}
	// The secret of one does not open the other.
	_, resp := rawConnect(t, b, strings.TrimPrefix(reg.URL, "https://"), credentials(a))
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("status %d; want 407", resp.StatusCode)
	}
}

// What is logged is for a terminal and for bug reports: no secret of the
// proxy, no header, no query string.
func TestTheSecretIsNotLogged(t *testing.T) {
	reg, other := newRegistry(t, true), newRegistry(t, true)
	var mu sync.Mutex
	var lines []string
	d := &decider{}
	p := start(t, Config{
		Hosts:  []Host{reg.host(t)},
		Decide: d.decide,
		Roots:  roots(reg),
		Logf: func(format string, args ...any) {
			mu.Lock()
			defer mu.Unlock()
			lines = append(lines, fmt.Sprintf(format, args...))
		},
	})
	c := client(t, p, other)
	get(t, c, reg.URL+"/npm/clean/-/clean-1.0.0.tgz?sig=signature", "Authorization", "Bearer registry-token")
	get(t, c, reg.URL+"/npm/evil/-/evil-1.0.0.tgz?sig=signature")
	get(t, c, reg.URL+"/npm/clean?sig=signature")
	get(t, c, other.URL+"/x?sig=signature")
	_, resp := rawConnect(t, p, "example.com:443", "Basic "+strings.Repeat("A", 40))
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status %d", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(lines) < 5 {
		t.Fatalf("logged %d lines: %q", len(lines), lines)
	}
	for _, line := range lines {
		for _, secret := range []string{p.token, strings.TrimPrefix(credentials(p), "Basic "), "signature", "registry-token", strings.Repeat("A", 40)} {
			if strings.Contains(line, secret) {
				t.Errorf("a secret is in the log: %s", line)
			}
		}
	}
}

// A tunnel to a host that is not intercepted is the proxy moving bytes for
// somebody else: there is a limit to how many it holds at once.
func TestTunnelLimit(t *testing.T) {
	reg, other := newRegistry(t, true), newRegistry(t, true)
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, Roots: roots(reg), MaxTunnels: 2})
	target := strings.TrimPrefix(other.URL, "https://")
	held := make([]net.Conn, 0, 2)
	for range 2 {
		conn, resp := rawConnect(t, p, target, credentials(p))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("tunnel: status %d", resp.StatusCode)
		}
		held = append(held, conn)
	}
	if _, resp := rawConnect(t, p, target, credentials(p)); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("a third tunnel: status %d; want 503", resp.StatusCode)
	}
	// An intercepted host is not a tunnel to somewhere else: it still works.
	if resp, _ := get(t, client(t, p), reg.URL+"/npm/clean"); resp.StatusCode != http.StatusOK {
		t.Errorf("an intercepted host at the tunnel limit: status %d", resp.StatusCode)
	}
	// A tunnel that ends gives its place back.
	_ = held[0].Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, resp := rawConnect(t, p, target, credentials(p))
		if resp.StatusCode == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no tunnel after one was closed: status %d", resp.StatusCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Connections past the limit wait: they are not served until one ends.
func TestConnectionLimit(t *testing.T) {
	reg := newRegistry(t, false)
	d := &decider{}
	p := start(t, Config{Hosts: []Host{reg.host(t)}, Decide: d.decide, MaxConns: 2})
	held := make([]net.Conn, 0, 2)
	for range 2 {
		conn, err := net.Dial("tcp", p.Addr())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		held = append(held, conn)
	}
	// Two connections that send nothing hold the two places (until the
	// proxy gives up on them, half a minute later). Connections are taken
	// in the order they were made, so the third is behind them.
	third, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	if _, err := io.WriteString(third, "GET http://example.invalid/ HTTP/1.1\r\nHost: example.invalid\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = third.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 12)
	if n, err := io.ReadFull(third, buf); err == nil {
		t.Fatalf("a third connection was served past the limit: %q", buf[:n])
	}
	_ = held[0].Close()
	_ = third.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(third, buf); err != nil || string(buf) != "HTTP/1.1 407" {
		t.Fatalf("after a connection ended the next one got %q, %v", buf, err)
	}
}
