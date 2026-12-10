package installproxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The listener accepts the request but never sends a header. It reports
// when it sees the proxy release the socket.
func stalledUpstream(t *testing.T) (*httptest.Server, <-chan struct{}, <-chan struct{}) {
	t.Helper()
	arrived, closed := make(chan struct{}), make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-r.Context().Done()
		close(closed)
	}))
	t.Cleanup(s.Close)
	t.Cleanup(s.CloseClientConnections)
	return s, arrived, closed
}

func waitUpstream(t *testing.T, signal <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestStalledRegistryHeadersAreRefused(t *testing.T) {
	reg, _, closed := stalledUpstream(t)
	host, port, err := net.SplitHostPort(reg.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	d := &decider{}
	p := start(t, Config{Hosts: []Host{{Name: host, Port: port, Kind: KindNpm}}, Decide: d.decide, upstreamTimeout: 100 * time.Millisecond})
	c := client(t, p)
	c.Timeout = 2 * time.Second
	resp, body := get(t, c, reg.URL+"/clean/-/clean-1.0.0.tgz")
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "timeout awaiting response headers") {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}
	if got := p.Refusals(); len(got) != 1 || !got[0].NoAnswer {
		t.Errorf("refusals %+v; want no answer", got)
	}
	waitUpstream(t, closed, "stalled registry socket to close")
}

func TestPendingUpstreamConnectCloses(t *testing.T) {
	for _, mode := range []string{"timeout", "client canceled", "proxy closed"} {
		t.Run(mode, func(t *testing.T) {
			server, arrived, closed := stalledUpstream(t)
			via, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			timeout := 30 * time.Second
			if mode == "timeout" {
				timeout = 100 * time.Millisecond
			}
			d := &decider{}
			p := start(t, Config{
				Hosts: DefaultHosts(), Decide: d.decide, upstreamTimeout: timeout,
				Upstream: func(string, string) *url.URL { return via },
			})
			conn, err := net.Dial("tcp", p.Addr())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprintf(conn, "CONNECT mirror.example:443 HTTP/1.1\r\nHost: mirror.example:443\r\nProxy-Authorization: %s\r\n\r\n", credentials(p)); err != nil {
				t.Fatal(err)
			}
			waitUpstream(t, arrived, "upstream CONNECT")
			switch mode {
			case "timeout":
				resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusBadGateway {
					t.Errorf("status %d; want a refused CONNECT", resp.StatusCode)
				}
				if got := p.Refusals(); len(got) != 1 || !got[0].NoAnswer {
					t.Errorf("refusals %+v; want no answer", got)
				}
			case "client canceled":
				_ = conn.Close()
			case "proxy closed":
				if err := p.Close(); err != nil {
					t.Fatal(err)
				}
			}
			waitUpstream(t, closed, "pending upstream CONNECT socket to close")
		})
	}
}

func TestEstablishedTunnelOutlivesConnectDeadline(t *testing.T) {
	const timeout = 200 * time.Millisecond
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		if err := buf.Flush(); err != nil {
			return
		}
		for _, chunk := range []string{"pay", "lo", "ad"} {
			time.Sleep(timeout / 2)
			if _, err := io.WriteString(conn, chunk); err != nil {
				return
			}
		}
	}))
	t.Cleanup(upstream.Close)
	via, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	d := &decider{}
	p := start(t, Config{Hosts: DefaultHosts(), Decide: d.decide, upstreamTimeout: timeout, Upstream: func(string, string) *url.URL { return via }})
	conn, resp := rawConnect(t, p, "mirror.example:443", credentials(p))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT got %d", resp.StatusCode)
	}
	data := make([]byte, len("payload"))
	if _, err := io.ReadFull(conn, data); err != nil || string(data) != "payload" {
		t.Fatalf("established tunnel was closed too soon: %q, %v", data, err)
	}
}

func TestIdleEstablishedTunnelClosesWithoutARefusal(t *testing.T) {
	reg := newRegistry(t, false)
	d := &decider{}
	p := start(t, Config{Hosts: DefaultHosts(), Decide: d.decide, dial: dialTo(reg), upstreamTimeout: 150 * time.Millisecond})
	conn, resp := rawConnect(t, p, "mirror.example:443", credentials(p))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT got %d", resp.StatusCode)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := conn.Read(make([]byte, 1))
	refs := p.Refusals()
	if !errors.Is(err, io.EOF) || len(refs) != 0 {
		t.Fatalf("read %v, refusals %+v", err, refs)
	}
}

func TestStalledUploadTimesOutBeforeHeaders(t *testing.T) {
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err == nil {
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(reg.Close)
	target, err := url.Parse(reg.URL)
	if err != nil {
		t.Fatal(err)
	}
	d := &decider{}
	p := start(t, Config{Hosts: []Host{{Name: target.Hostname(), Port: target.Port(), Kind: KindNpm}}, Decide: d.decide, upstreamTimeout: 150 * time.Millisecond})
	conn := openHTTPProxyConn(t, p)
	if _, err := fmt.Fprintf(conn, "POST %s/clean/-/clean-1.0.0.tgz HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nContent-Length: 10\r\n\r\npart", reg.URL, target.Host, credentials(p)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if refs := p.Refusals(); resp.StatusCode != http.StatusBadGateway || err != nil ||
		!strings.Contains(string(body), "idle timeout") || len(refs) != 1 || !refs[0].NoAnswer {
		t.Fatalf("status %d, body %q, read %v, refusals %+v", resp.StatusCode, body, err, refs)
	}
}

func TestIdleUpgradeClosesWithoutARefusal(t *testing.T) {
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: demo\r\n\r\n")
		if err := buf.Flush(); err != nil {
			return
		}
		_, _ = io.Copy(conn, conn) // echo traffic until the upgraded connection closes
	}))
	t.Cleanup(reg.Close)
	u, err := url.Parse(reg.URL)
	if err != nil {
		t.Fatal(err)
	}
	d := &decider{}
	const timeout = 200 * time.Millisecond
	p := start(t, Config{Hosts: []Host{{Name: u.Hostname(), Port: u.Port(), Kind: KindNpm}}, Decide: d.decide, upstreamTimeout: timeout})
	conn := openHTTPProxyConn(t, p)
	if _, err := fmt.Fprintf(conn, "GET %s/upgrade HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nConnection: Upgrade\r\nUpgrade: demo\r\n\r\n", reg.URL, u.Host, credentials(p)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade response %v, error %v", resp, err)
	}
	defer resp.Body.Close()
	// Traffic in either direction keeps the upgrade alive beyond one budget.
	for range 4 {
		time.Sleep(timeout / 2)
		if _, err := io.WriteString(conn, "ping\n"); err != nil {
			t.Fatal(err)
		}
		got, err := br.ReadString('\n')
		if err != nil || got != "ping\n" {
			t.Fatalf("echo %q, error %v", got, err)
		}
	}
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) || len(p.Refusals()) != 0 {
		t.Fatalf("idle read %v, refusals %+v", err, p.Refusals())
	}
}

func openHTTPProxyConn(t *testing.T, p *Proxy) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestActiveUploadOutlivesIdleBudget(t *testing.T) {
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "upload read failed", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(reg.Close)
	target, err := url.Parse(reg.URL)
	if err != nil {
		t.Fatal(err)
	}
	d := &decider{}
	const timeout = 400 * time.Millisecond
	p := start(t, Config{Hosts: []Host{{Name: target.Hostname(), Port: target.Port(), Kind: KindNpm}}, Decide: d.decide, upstreamTimeout: timeout})
	conn := openHTTPProxyConn(t, p)
	if _, err := fmt.Fprintf(conn, "POST %s/clean/-/clean-1.0.0.tgz HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nContent-Length: 6\r\n\r\n", reg.URL, target.Host, credentials(p)); err != nil {
		t.Fatal(err)
	}
	for _, c := range "abcdef" {
		time.Sleep(timeout / 4)
		if _, err := io.WriteString(conn, string(c)); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || err != nil || string(body) != "abcdef" || len(p.Refusals()) != 0 {
		t.Fatalf("status %d, body %q, read %v, refusals %+v", resp.StatusCode, body, err, p.Refusals())
	}
}

func TestRejectedUpgradeClosesUpstreamImmediately(t *testing.T) {
	closed := make(chan struct{})
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: unexpected\r\n\r\n")
		if err := buf.Flush(); err != nil {
			return
		}
		if _, err := conn.Read(make([]byte, 1)); errors.Is(err, io.EOF) {
			close(closed)
		}
	}))
	t.Cleanup(reg.Close)
	d := &decider{}
	p := start(t, Config{Hosts: DefaultHosts(), Decide: d.decide, upstreamTimeout: 30 * time.Second})
	resp, _ := get(t, client(t, p), reg.URL+"/upgrade", "Connection", "Upgrade", "Upgrade", "demo")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want rejected upgrade", resp.StatusCode)
	}
	waitUpstream(t, closed, "rejected upstream upgrade to close")
}
