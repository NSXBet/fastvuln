package installproxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// Host is a registry host the proxy intercepts.
type Host struct {
	Name string // DNS name or IP address, lower case
	Port string // "" for every port
	Kind Kind
}

// DefaultHosts are the public registries: npm (and the alias Yarn 1 uses)
// and PyPI with its file host.
func DefaultHosts() []Host {
	return []Host{
		{Name: "registry.npmjs.org", Kind: KindNpm},
		{Name: "registry.yarnpkg.com", Kind: KindNpm},
		{Name: "pypi.org", Kind: KindPyPI},
		{Name: "files.pythonhosted.org", Kind: KindPyPI},
	}
}

// ParseHosts reads a comma-separated list of ecosystem=host[:port] entries.
// A registry's ecosystem must be unambiguous before it can be intercepted.
func ParseHosts(list string) ([]Host, error) {
	entries := strings.Split(list, ",")
	hosts := make([]Host, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		ecosystem, hostport, _ := strings.Cut(entry, "=")
		var kind Kind
		switch strings.ToLower(strings.TrimSpace(ecosystem)) {
		case "npm":
			kind = KindNpm
		case "pypi":
			kind = KindPyPI
		default:
			return nil, errors.New("want npm=host[:port] or pypi=host[:port]")
		}
		u, err := url.Parse("http://" + strings.TrimSpace(hostport))
		if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.ForceQuery || u.RawQuery != "" || strings.ContainsAny(hostport, "*#%") {
			return nil, errors.New("want a registry host with an optional port")
		}
		name, port := normalizeHost(u.Hostname()), u.Port()
		if name == "" || (strings.Contains(name, ":") || strings.ContainsAny(u.Host, "[]")) && net.ParseIP(name) == nil || strings.HasSuffix(u.Host, ":") {
			return nil, errors.New("want a registry host with an optional port")
		}
		if port != "" {
			n, err := strconv.ParseUint(port, 10, 16)
			if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
				return nil, errors.New("invalid registry port")
			}
		}
		conflicts := func(h Host) bool {
			return h.Name == name && (h.Port == "" || port == "" || h.Port == port) && h.Kind != kind
		}
		if slices.ContainsFunc(DefaultHosts(), conflicts) || slices.ContainsFunc(hosts, conflicts) {
			return nil, fmt.Errorf("conflicting ecosystems for %s", u.Host)
		}
		hosts = append(hosts, Host{Name: name, Port: port, Kind: kind})
	}
	return hosts, nil
}

func normalizeHost(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// Decider says whether a download may go on. candidates are the package
// versions the file may be (one, except for a source distribution whose
// file name reads more than one way). It returns the reason to refuse the
// download, or "" to let it through. An error refuses it too. It is called
// from many goroutines at once.
type Decider func(ctx context.Context, candidates []Artifact) (reason string, err error)

// Refusal is one download the proxy refused.
type Refusal struct {
	URL       string
	Artifacts []Artifact
	Reason    string
	NoAnswer  bool
}

// Limits of one proxy, when Config leaves them at zero.
const (
	// DefaultMaxConns is how many client connections are served at once;
	// the next one waits. A package manager opens a few dozen.
	DefaultMaxConns = 512
	// DefaultMaxTunnels is how many tunnels to hosts that are not
	// intercepted are open at once; the next one is refused.
	DefaultMaxTunnels = 128
	// DefaultCloseWait is how long Close waits for the decisions in flight.
	DefaultCloseWait = 5 * time.Second
)

// proxyUser is the user name in the proxy URL; the password is the secret.
const proxyUser = "fastvuln"

// Config configures Start.
type Config struct {
	Hosts  []Host
	Decide Decider
	// Permit limits a resolver's transport before dialing. Without Hosts
	// this is an admission-only proxy and leaves its TLS untouched.
	Permit func(scheme, authority string) bool
	// Recorder collects only counts and timings. Nil disables metrics.
	Recorder *events.Recorder
	// Upstream is the proxy to reach an authority through, nil for none
	// (UpstreamProxy reads it from the environment).
	Upstream func(scheme, authority string) *url.URL
	// Roots verify the certificates of the registries; nil means the system
	// roots.
	Roots *x509.CertPool
	// Logf, when set, receives one line per request. The lines never hold
	// the secret of the proxy URL, a query string or a header.
	Logf func(format string, args ...any)
	// MaxConns, MaxTunnels and CloseWait replace the defaults above.
	MaxConns   int
	MaxTunnels int
	CloseWait  time.Duration

	// For the tests of this package: how to connect to a host, the
	// authority to use instead of one made for Hosts, and what signs the
	// certificate presented as a host.
	dial            func(ctx context.Context, network, addr string) (net.Conn, error)
	authority       *Authority
	leaf            func(host string) (*tls.Certificate, error)
	upstreamTimeout time.Duration
}

// Proxy is a running proxy.
//
// What it enforces, and what it does not. It judges a request when two
// things hold: the request is for a host of Config.Hosts, and its path is
// the file name of a package (Classify). Everything else it moves without
// looking:
//
//   - a host that is not in the list is a blind tunnel: the same registry
//     under another name or by its address, a mirror, a git remote, a
//     tarball URL on any other site;
//   - on an intercepted host, a path that is not a package file name is
//     forwarded as metadata, which most of them are. A registry that serves
//     package files under such paths is not judged. A package file whose
//     name cannot be read is refused, not forwarded;
//   - the decision is on the name and version in the path. The proxy does
//     not open the file: a registry that serves other bytes under a clean
//     name is believed;
//   - a response that redirects a path that was not judged to a host that
//     is not intercepted is forwarded, and recorded (Unchecked) so that the
//     caller can say so;
//   - a version the tool already has in its cache is never requested, and
//     a process that ignores or unsets the proxy variables never connects.
//
// The tests named TestNotSeen* show each of these.
type Proxy struct {
	cfg       Config
	metrics   *requestMetrics
	authority *Authority
	listener  net.Listener
	outer     *http.Server // what clients connect to
	inner     *http.Server // requests inside an intercepted tunnel
	tunnels   *connListener
	transport *http.Transport
	forward   *httputil.ReverseProxy
	// token is the secret a client has to send: the proxy listens on
	// loopback, which every process of the machine can reach.
	token       string
	tunnelSlots chan struct{}
	ctx         context.Context // cancelled by Close
	cancel      context.CancelFunc
	closeOnce   sync.Once
	closeErr    error

	mu        sync.Mutex
	refusals  []Refusal
	unchecked []string
	conns     map[net.Conn]struct{} // hijacked: the servers no longer close them
	closed    bool
	deciding  int           // decisions in flight
	idle      chan struct{} // closed when deciding reaches zero after Close
}

var defaultProxyDial = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext

// Start listens on a loopback port and serves until Close.
func Start(cfg Config) (*Proxy, error) {
	if cfg.Decide == nil && (cfg.Permit == nil || len(cfg.Hosts) != 0) {
		return nil, errors.New("installproxy: no Decider")
	}
	names := make([]string, 0, len(cfg.Hosts))
	for _, h := range cfg.Hosts {
		if !slices.Contains(names, h.Name) {
			names = append(names, h.Name)
		}
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = DefaultMaxConns
	}
	if cfg.MaxTunnels <= 0 {
		cfg.MaxTunnels = DefaultMaxTunnels
	}
	if cfg.CloseWait <= 0 {
		cfg.CloseWait = DefaultCloseWait
	}
	if cfg.upstreamTimeout <= 0 {
		cfg.upstreamTimeout = 30 * time.Second
	}
	if cfg.dial == nil {
		cfg.dial = defaultProxyDial
	}
	authority := cfg.authority
	if authority == nil && (len(names) != 0 || cfg.Permit == nil) {
		var err error
		if authority, err = NewAuthority(names); err != nil {
			return nil, err
		}
	}
	if cfg.leaf == nil && authority != nil {
		cfg.leaf = authority.Leaf
	}
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ln := newLimitListener(tcp, cfg.MaxConns)
	p := &Proxy{
		cfg:         cfg,
		authority:   authority,
		listener:    ln,
		tunnels:     newConnListener(ln.Addr()),
		token:       hex.EncodeToString(secret),
		tunnelSlots: make(chan struct{}, cfg.MaxTunnels),
		conns:       map[net.Conn]struct{}{},
	}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.metrics = newRequestMetrics(cfg.Recorder)
	p.transport = &http.Transport{
		Proxy: func(r *http.Request) (*url.URL, error) {
			authority := r.URL.Host
			if request, ok := r.Context().Value(interceptedKey{}).(interceptedRequest); ok {
				authority = request.bypassAuthority
			}
			return p.upstream(r.URL.Scheme, authority), nil
		},
		DialContext:           cfg.dial,
		TLSClientConfig:       &tls.Config{RootCAs: cfg.Roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: cfg.upstreamTimeout,
		ForceAttemptHTTP2:     true,
		// The body a client gets is the body the registry sent: no
		// transparent gzip in between.
		DisableCompression:  true,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
	}
	quiet := log.New(io.Discard, "", 0)
	p.forward = &httputil.ReverseProxy{
		Transport: idleTransport{p},
		ErrorLog:  quiet,
		Rewrite: func(pr *httputil.ProxyRequest) {
			// ReverseProxy drops these before Rewrite; a proxy that forwards
			// headers untouched puts them back.
			for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if v, ok := pr.In.Header[h]; ok {
					pr.Out.Header[h] = v
				}
			}
		},
		ModifyResponse: p.noteRedirect,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			p.logf("error %s %s://%s%s: %v", r.Method, r.URL.Scheme, r.URL.Host, r.URL.EscapedPath(), err)
			if request, ok := r.Context().Value(interceptedKey{}).(interceptedRequest); ok && r.Context().Err() == nil {
				p.recordRefusal(request, fmt.Sprintf("fastvuln: cannot reach %s: %v", request.shown, err), true)
			}
			http.Error(w, "fastvuln install proxy: "+r.URL.Host+": "+err.Error(), http.StatusBadGateway)
		},
	}
	// Cancel pending upstream work as soon as shutdown begins, even while
	// Close waits for decisions to finish.
	baseContext := func(net.Listener) context.Context { return p.ctx }
	// A connection that sends no request is dropped after ReadHeaderTimeout,
	// so that holding connections open does not use up MaxConns for long.
	p.outer = &http.Server{
		Handler:           http.HandlerFunc(p.serveClient),
		BaseContext:       baseContext,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          quiet,
	}
	p.inner = &http.Server{
		Handler:           http.HandlerFunc(p.serveTunnel),
		BaseContext:       baseContext,
		ReadHeaderTimeout: time.Minute,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          quiet,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, tunnelKey{}, c)
		},
	}
	go func() { _ = p.outer.Serve(ln) }()
	go func() { _ = p.inner.Serve(p.tunnels) }()
	return p, nil
}

// URL is what HTTPS_PROXY and HTTP_PROXY are set to. It holds the secret of
// this proxy as the password: a client that does not send it is refused
// (407), so the URL is for the environment of the command and for nothing
// that is printed or stored.
func (p *Proxy) URL() string {
	return "http://" + proxyUser + ":" + p.token + "@" + p.listener.Addr().String()
}

// Addr is where the proxy listens, without the secret.
func (p *Proxy) Addr() string { return p.listener.Addr().String() }

// Authority is the certificate authority clients must trust.
func (p *Proxy) Authority() *Authority { return p.authority }

// Refusals are the downloads refused so far, in order. After Close has
// returned without an error the list is final.
func (p *Proxy) Refusals() []Refusal {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.refusals)
}

// Unchecked are the things the proxy let through and wants said: one line
// each, without the "fastvuln:" prefix. Today, a request that was not
// judged and was redirected to a host the proxy does not intercept.
func (p *Proxy) Unchecked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.unchecked)
}

// Close stops the proxy, in this order: it stops accepting connections and
// starting decisions, cancels the context of the decisions in flight and
// waits for them (Config.CloseWait at most), then closes every connection.
// When it returns nil no Decider is running and none will be called again,
// so the caller may read Refusals and close what the Decider reads. An
// error means decisions were still running when the wait ended.
func (p *Proxy) Close() error {
	p.closeOnce.Do(func() { p.closeErr = p.shutdown() })
	return p.closeErr
}

func (p *Proxy) shutdown() error {
	defer p.metrics.finish()
	p.mu.Lock()
	p.closed = true
	idle := make(chan struct{})
	if p.deciding == 0 {
		close(idle)
	} else {
		p.idle = idle
	}
	p.mu.Unlock()
	_ = p.listener.Close()
	p.cancel()

	var err error
	timer := time.NewTimer(p.cfg.CloseWait)
	select {
	case <-idle:
		timer.Stop()
	case <-timer.C:
		p.mu.Lock()
		err = fmt.Errorf("installproxy: %d decision(s) still running %s after the proxy closed", p.deciding, p.cfg.CloseWait)
		p.mu.Unlock()
	}

	p.mu.Lock()
	conns := p.conns
	p.conns = map[net.Conn]struct{}{}
	p.mu.Unlock()
	_ = p.outer.Close()
	_ = p.inner.Close()
	for c := range conns {
		_ = c.Close()
	}
	p.transport.CloseIdleConnections()
	return err
}

// begin starts a decision; false when the proxy is closing, and then
// nothing may be decided or recorded.
func (p *Proxy) begin() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.deciding++
	return true
}

func (p *Proxy) end() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deciding--
	if p.deciding == 0 && p.idle != nil {
		close(p.idle)
		p.idle = nil
	}
}

func (p *Proxy) logf(format string, args ...any) {
	if p.cfg.Logf != nil {
		p.cfg.Logf(format, args...)
	}
}

// upstream is the proxy of the user to reach authority through. It is never
// this proxy: a request would come back to it for ever.
func (p *Proxy) upstream(scheme, authority string) *url.URL {
	if p.cfg.Upstream == nil {
		return nil
	}
	via := p.cfg.Upstream(scheme, authority)
	if via != nil && via.Host == p.listener.Addr().String() {
		return nil
	}
	return via
}

// authorized reports whether r carries the secret of this proxy as HTTP
// Basic proxy credentials. The comparison takes the same time whatever the
// client sent.
func (p *Proxy) authorized(r *http.Request) bool {
	scheme, encoded, ok := strings.Cut(r.Header.Get("Proxy-Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		encoded = ""
	}
	want := base64.StdEncoding.EncodeToString([]byte(proxyUser + ":" + p.token))
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(encoded)), []byte(want)) == 1
}

// match returns the intercepted host a request for name:port is for.
func (p *Proxy) match(name, port string) *Host {
	name = normalizeHost(name)
	for i := range p.cfg.Hosts {
		if h := &p.cfg.Hosts[i]; h.Name == name && (h.Port == "" || h.Port == port) {
			return h
		}
	}
	return nil
}

// track remembers a hijacked connection so Close can close it; false when
// the proxy is already closed.
func (p *Proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *Proxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

// serveClient answers what a client sends to the proxy itself: CONNECT, or
// a request with an absolute URL (how plain HTTP goes through a proxy).
func (p *Proxy) serveClient(w http.ResponseWriter, r *http.Request) {
	if !p.authorized(r) {
		// Without this any process on the machine could use the proxy to
		// reach other hosts, through the proxy of the user and with its
		// credentials when there is one.
		p.logf("deny %s %s: no credentials of this proxy", r.Method, r.Host)
		w.Header().Set("Proxy-Authenticate", `Basic realm="fastvuln install proxy"`)
		w.Header().Set("Connection", "close")
		http.Error(w, "fastvuln install proxy: this proxy serves the command it was started for", http.StatusProxyAuthRequired)
		return
	}
	r.Header.Del("Proxy-Authorization")
	if p.ctx.Err() != nil {
		closing(w)
		return
	}
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	if !r.URL.IsAbs() || r.URL.Host == "" || r.URL.Scheme != "http" && r.URL.Scheme != "https" {
		http.Error(w, "fastvuln install proxy: this is a proxy, not a server", http.StatusBadRequest)
		return
	}
	if !p.admit(w, r.URL.Scheme, r.URL.Host) {
		return
	}
	port := r.URL.Port()
	if port == "" {
		port = defaultPort(r.URL.Scheme)
	}
	if h := p.match(r.URL.Hostname(), port); h != nil {
		p.intercepted(w, r, h, r.URL.Scheme, r.URL.Host)
		return
	}
	p.logf("forward %s %s://%s%s", r.Method, r.URL.Scheme, r.URL.Host, r.URL.EscapedPath())
	p.forwardRequest(w, r)
}

func (p *Proxy) admit(w http.ResponseWriter, scheme, authority string) bool {
	if p.cfg.Permit == nil || p.cfg.Permit(scheme, authority) {
		return true
	}
	reason := fmt.Sprintf("fastvuln: resolution refused a connection outside the configured registry origins: %s://%s", scheme, authority)
	p.recordRefusal(interceptedRequest{shown: authority}, reason, true)
	http.Error(w, reason, http.StatusForbidden)
	return false
}

// connect opens a tunnel. To an intercepted host the proxy is the other
// end; to any other host it only moves bytes.
func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	name, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "fastvuln install proxy: CONNECT wants host:port", http.StatusBadRequest)
		return
	}
	if !p.admit(w, "https", r.Host) {
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "fastvuln install proxy: cannot tunnel", http.StatusInternalServerError)
		return
	}
	host := p.match(name, port)
	var remote net.Conn
	if host == nil {
		select {
		case p.tunnelSlots <- struct{}{}:
			defer func() { <-p.tunnelSlots }()
		default:
			p.logf("error CONNECT %s: too many tunnels", r.Host)
			http.Error(w, "fastvuln install proxy: too many tunnels open at once", http.StatusServiceUnavailable)
			return
		}
		if remote, err = p.dialTunnel(r.Context(), r.Host); err != nil {
			p.logf("error CONNECT %s: %v", r.Host, err)
			if r.Context().Err() == nil {
				p.recordRefusal(interceptedRequest{shown: r.Host}, fmt.Sprintf("fastvuln: cannot open tunnel to %s: %v", r.Host, err), true)
			}
			http.Error(w, "fastvuln install proxy: "+err.Error(), http.StatusBadGateway)
			return
		}
	}
	raw, buf, err := hijacker.Hijack()
	if err != nil {
		if remote != nil {
			_ = remote.Close()
		}
		return
	}
	client := &bufConn{Conn: raw, r: buf.Reader}
	if !p.track(client) {
		_ = client.Close()
		if remote != nil {
			_ = remote.Close()
		}
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		p.drop(client, remote)
		return
	}
	if host == nil {
		p.logf("tunnel %s", r.Host)
		if !p.track(remote) {
			p.drop(client, remote)
			return
		}
		pipe(client, remote, p.cfg.upstreamTimeout, func() {
			p.idleFailure(interceptedRequest{shown: r.Host}, "tunnel")
		})
		p.drop(client, remote)
		return
	}
	p.terminate(client, host, net.JoinHostPort(normalizeHost(name), port))
}

func (p *Proxy) drop(conns ...net.Conn) {
	for _, c := range conns {
		if c != nil {
			p.untrack(c)
			_ = c.Close()
		}
	}
}

// terminate is the registry's end of an intercepted tunnel: TLS with a
// leaf certificate for the host when the client starts a handshake, plain
// HTTP otherwise (a client may tunnel to a registry that has no TLS). The
// connection then goes to the inner server.
func (p *Proxy) terminate(client *bufConn, host *Host, authority string) {
	first, err := client.r.Peek(1)
	if err != nil {
		p.drop(client)
		return
	}
	t := &tunnelConn{Conn: client, host: host, authority: authority, scheme: "http", untrack: func() { p.untrack(client) }}
	if first[0] == 0x16 { // a TLS handshake record
		leaf, err := p.cfg.leaf(host.Name)
		if err != nil {
			p.logf("error %s: %v", authority, err)
			p.drop(client)
			return
		}
		secure := tls.Server(client, &tls.Config{
			Certificates: []tls.Certificate{*leaf},
			NextProtos:   []string{"http/1.1"},
			MinVersion:   tls.VersionTLS12,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err = secure.HandshakeContext(ctx)
		cancel()
		if err != nil {
			// Most often a client that does not trust the authority: it
			// gets no response at all, which is the closed side to fail on.
			p.logf("error %s: TLS handshake: %v", authority, err)
			p.drop(client)
			return
		}
		t.Conn, t.scheme = secure, "https"
	}
	if !p.tunnels.deliver(t) {
		p.drop(client)
	}
}

// serveTunnel answers a request inside an intercepted tunnel. Where it goes
// is what the tunnel was opened to, never what its Host header says.
func (p *Proxy) serveTunnel(w http.ResponseWriter, r *http.Request) {
	t, ok := r.Context().Value(tunnelKey{}).(*tunnelConn)
	if !ok {
		http.Error(w, "fastvuln install proxy: no tunnel", http.StatusInternalServerError)
		return
	}
	if p.ctx.Err() != nil {
		closing(w)
		return
	}
	p.intercepted(w, r, t.host, t.scheme, t.bypassAuthority(r.Host))
}

func closing(w http.ResponseWriter) {
	w.Header().Set("Connection", "close")
	http.Error(w, "fastvuln install proxy: the command it served is over", http.StatusServiceUnavailable)
}

// intercepted decides on a request to an intercepted host, then forwards it
// or refuses it.
func (p *Proxy) intercepted(w http.ResponseWriter, r *http.Request, host *Host, scheme, authority string) {
	target := *r.URL
	target.Scheme, target.Host = scheme, stripDefaultPort(scheme, authority)
	// What is logged and recorded has no query: a signed URL keeps its
	// signature there.
	shown := scheme + "://" + target.Host + target.EscapedPath()
	class, candidates := Classify(host.Kind, r.URL.Path)
	request := interceptedRequest{shown: shown, candidates: candidates, bypassAuthority: authority}
	if class == NotArtifact {
		// Not a package file by its name: metadata, as far as the proxy can
		// tell. It is forwarded without a decision (see Proxy).
		p.logf("pass %s %s", r.Method, shown)
	} else {
		var timing *requestTiming
		if p.metrics != nil {
			timing = &requestTiming{start: time.Now()}
		}
		reason, ok := p.judge(r.Context(), class, candidates, shown, timing)
		if timing != nil && timing.sample {
			defer p.metrics.record(timing)
			request.timing = timing
		}
		if !ok {
			closing(w)
			return
		}
		if reason != "" {
			p.logf("refuse %s %s", r.Method, shown)
			refuse(w, r, host, candidates, reason)
			return
		}
		p.logf("allow %s %s (%s)", r.Method, shown, describe(candidates))
	}
	ctx := context.WithValue(r.Context(), interceptedKey{}, request)
	out := r.WithContext(ctx)
	out.URL, out.Host = &target, target.Host
	p.forwardRequest(w, out)
}

// judge decides on a package file and records a refusal. It returns the
// reason to refuse, "" to forward; ok is false when the proxy is closing,
// and the request is then neither forwarded nor recorded. Close waits for
// the whole of it, so a refusal is in Refusals before Close returns.
func (p *Proxy) judge(ctx context.Context, class Class, candidates []Artifact, shown string, timing *requestTiming) (reason string, ok bool) {
	if !p.begin() {
		return "", false
	}
	defer p.end()
	noAnswer := class == Ambiguous
	if class == Ambiguous {
		reason = "fastvuln blocked the install:\n  cannot tell which package version " + shown + " is"
	} else {
		ctx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(p.ctx, cancel)
		var err error
		reason, err = p.cfg.Decide(ctx, candidates)
		stop()
		cancel()
		if err != nil {
			noAnswer = true
			reason = fmt.Sprintf("fastvuln blocked the install:\n  cannot check %s: %v", describe(candidates), err)
		}
	}
	if timing != nil {
		timing.verdict = events.ValueAllowed
		if noAnswer {
			timing.verdict = events.ValueNoAnswer
		} else if reason != "" {
			timing.verdict = events.ValueRefused
		}
		timing.judge = time.Since(timing.start)
		timing.sample = p.metrics.count(timing.verdict)
	}
	if reason == "" {
		// Allowed, but Close gave up waiting meanwhile: what the decision
		// read may be gone, and nobody is left to be told.
		return "", p.ctx.Err() == nil
	}
	p.recordRefusal(interceptedRequest{shown: shown, candidates: candidates}, reason, noAnswer)
	return reason, true
}

type interceptedKey struct{}

type interceptedRequest struct {
	shown           string
	candidates      []Artifact
	bypassAuthority string
	timing          *requestTiming
}

func (p *Proxy) recordRefusal(request interceptedRequest, reason string, noAnswer bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refusals = append(p.refusals, Refusal{URL: request.shown, Artifacts: request.candidates, Reason: reason, NoAnswer: noAnswer})
}

// noteRedirect records a redirect that takes a request the proxy did not
// judge to a host it does not intercept. An already judged download must
// not be handed off to a host or path where the proxy cannot judge it.
func (p *Proxy) noteRedirect(resp *http.Response) error {
	if resp.StatusCode < 300 || resp.StatusCode > 399 || resp.Request == nil || resp.Header.Get("Location") == "" {
		return nil
	}
	request, ok := resp.Request.Context().Value(interceptedKey{}).(interceptedRequest)
	if !ok {
		return nil
	}
	to, err := resp.Location()
	destination := "outside the intercepted registries"
	if err == nil && (to.Scheme == "http" || to.Scheme == "https") {
		port := to.Port()
		if port == "" {
			port = defaultPort(to.Scheme)
		}
		if host := p.match(to.Hostname(), port); host != nil {
			class, _ := Classify(host.Kind, to.Path)
			if len(request.candidates) == 0 || class == IsArtifact {
				return nil
			}
			destination = "to an unrecognized package path"
		}
	}
	if len(request.candidates) != 0 {
		reason := "fastvuln: refusing redirect for " + request.shown + " " + destination
		p.recordRefusal(request, reason, true)
		p.logf("refuse %s %s: redirect %s", resp.Request.Method, request.shown, destination)
		_ = resp.Body.Close()
		body := reason + "\n"
		resp.StatusCode, resp.Status = http.StatusForbidden, "403 Forbidden"
		resp.Header = http.Header{"Content-Type": {"text/plain; charset=utf-8"}}
		resp.Header.Set("Cache-Control", "no-store")
		resp.ContentLength, resp.Body = int64(len(body)), io.NopCloser(strings.NewReader(body))
		return nil
	}
	if err != nil || to.Host == "" {
		return nil
	}
	// Host only: the rest of a storage URL is often a signature.
	note := request.shown + " redirects to " + to.Host + ", which the install proxy does not intercept"
	p.logf("unchecked %s", note)
	p.mu.Lock()
	if !slices.Contains(p.unchecked, note) {
		p.unchecked = append(p.unchecked, note)
	}
	p.mu.Unlock()
	return nil
}

// refuse answers 403. npm prints the "error" of a JSON body; the other
// tools print nothing of it, which is why the wrapper prints the recorded
// reasons itself.
func refuse(w http.ResponseWriter, r *http.Request, host *Host, candidates []Artifact, reason string) {
	asJSON := host.Kind == KindNpm || len(candidates) > 0 && candidates[0].Ecosystem == "npm"
	body := []byte(reason + "\n")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if asJSON {
		body, _ = json.Marshal(map[string]string{"error": reason})
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func describe(candidates []Artifact) string {
	parts := make([]string, 0, len(candidates))
	for _, a := range candidates {
		parts = append(parts, a.Name+"@"+a.Version)
	}
	return strings.Join(parts, " or ")
}

// dialTunnel connects to authority (host:port), through the user's own
// proxy when there is one.
func (p *Proxy) dialTunnel(ctx context.Context, authority string) (_ net.Conn, err error) {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.upstreamTimeout)
	defer cancel()
	// CONNECT always supplies a port. On a blind HTTPS tunnel, :443
	// does not tell us whether the client's URL specified it. Do not
	// grant a port-specific bypass based on a possibly implicit port.
	via := p.upstream("https", stripDefaultPort("https", authority))
	if via == nil {
		return p.cfg.dial(ctx, "tcp", authority)
	}
	addr := via.Host
	if via.Port() == "" {
		addr = net.JoinHostPort(via.Hostname(), defaultPort(via.Scheme))
	}
	raw, err := p.cfg.dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// Plain CONNECT reads and writes do not observe a context on their own.
	// Stop this close before handing a successful tunnel to the caller.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer func() {
		if err != nil {
			stop()
			_ = raw.Close()
			if ctx.Err() != nil {
				err = ctx.Err()
			}
		}
	}()
	conn := raw
	if via.Scheme == "https" {
		secure := tls.Client(conn, &tls.Config{ServerName: via.Hostname(), RootCAs: p.cfg.Roots, MinVersion: tls.VersionTLS12})
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = secure
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: authority}, Host: authority, Header: http.Header{}}
	if via.User != nil {
		password, _ := via.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(via.User.Username()+":"+password)))
	}
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	// The body of a successful CONNECT is the tunnel itself: closing it
	// would read the tunnel to its end.
	resp, err := http.ReadResponse(br, req) //nolint:bodyclose
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy %s refused the tunnel to %s: %s", via.Host, authority, resp.Status)
	}
	if !stop() || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return &bufConn{Conn: conn, r: br}, nil
}

// pipe copies both ways until both directions end or neither makes progress.
func pipe(a, b net.Conn, timeout time.Duration, onIdle func()) {
	var deadlineMu sync.Mutex
	progress := func() {
		deadlineMu.Lock()
		defer deadlineMu.Unlock()
		deadline := time.Now().Add(timeout)
		_ = a.SetDeadline(deadline)
		_ = b.SetDeadline(deadline)
	}
	progress()
	var idle sync.Once
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(tunnelProgress{dst, progress}, src)
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			idle.Do(func() {
				onIdle()
				_ = a.Close()
				_ = b.Close()
			})
			return
		}
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

type tunnelProgress struct {
	io.Writer
	progress func()
}

func (w tunnelProgress) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	if n > 0 {
		w.progress()
	}
	return n, err
}

func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

func stripDefaultPort(scheme, authority string) string {
	if name, port, err := net.SplitHostPort(authority); err == nil && port == defaultPort(scheme) {
		if strings.Contains(name, ":") {
			return "[" + name + "]"
		}
		return name
	}
	return authority
}

// bufConn is a connection whose first bytes were already read into r.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// CloseWrite half-closes when the connection can.
func (c *bufConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return c.Close()
}

type tunnelKey struct{}

// tunnelConn is an intercepted tunnel handed to the inner server, with
// where it was opened to.
type tunnelConn struct {
	net.Conn
	host      *Host
	authority string
	scheme    string
	untrack   func()
	once      sync.Once
}

// bypassAuthority keeps a default port only if the inner client requests
// it explicitly on the same host. Host can confirm a port, but can never
// change the destination established by CONNECT.
func (t *tunnelConn) bypassAuthority(host string) string {
	name, port, _ := net.SplitHostPort(t.authority)
	if nameInHeader, portInHeader, err := net.SplitHostPort(host); err == nil &&
		normalizeHost(nameInHeader) == normalizeHost(name) && portInHeader == port {
		return t.authority
	}
	return stripDefaultPort(t.scheme, t.authority)
}

// Close closes the tunnel; the inner server owns it by now.
func (t *tunnelConn) Close() error {
	t.once.Do(t.untrack)
	return t.Conn.Close()
}

// limitListener serves a limited number of connections at once: Accept waits for one of
// them to close before it takes the next.
type limitListener struct {
	net.Listener
	slots chan struct{}
	done  chan struct{}
	once  sync.Once
}

func newLimitListener(ln net.Listener, limit int) *limitListener {
	return &limitListener{Listener: ln, slots: make(chan struct{}, limit), done: make(chan struct{})}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.slots }}, nil
}

func (l *limitListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *limitConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// CloseWrite half-closes when the connection can.
func (c *limitConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return c.Close()
}

// connListener hands connections accepted elsewhere to an http.Server.
type connListener struct {
	addr  net.Addr
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newConnListener(addr net.Addr) *connListener {
	return &connListener{addr: addr, conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *connListener) deliver(c net.Conn) bool {
	select {
	case l.conns <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *connListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *connListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *connListener) Addr() net.Addr { return l.addr }
