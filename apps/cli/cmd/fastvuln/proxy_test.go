package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/apps/cli/internal/installproxy"
	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// toolMain fetches each URL the way a package manager would with the
// environment it was given: through HTTPS_PROXY or HTTP_PROXY except for a
// host NO_PROXY names, trusting SSL_CERT_FILE and nothing else. It prints
// one line per URL and says where its trust came from, then exits with
// FASTVULN_TEST_EXIT. With FASTVULN_TEST_DIRECT it ignores the proxy, as a
// program that does not read the variables does; with FASTVULN_TEST_DUMP it
// copies there the certificate files it was told to trust.
func toolMain(urls []string) int {
	if len(urls) > 0 && urls[0] == "-e" {
		// The fixture's fake Node runtime reports only the explicit
		// extra roots, which hold the loopback registry certificate.
		data, err := os.ReadFile(os.Getenv("NODE_EXTRA_CA_CERTS"))
		if err != nil {
			return 93
		}
		_, _ = os.Stdout.Write(data)
		return 0
	}
	if len(urls) >= 2 && urls[0] == "config" && urls[1] == "list" {
		dir, _ := os.Getwd()
		settings := installproxy.ReadSettings(os.Environ(), dir, slices.Contains(urls, "--global")).Npm
		if ca := os.Getenv("FASTVULN_TEST_EFFECTIVE_NPM_CAFILE"); ca != "" {
			settings.CAFile = ca
		}
		cfg := map[string]any{"cafile": settings.CAFile, "ca": nil, "strict-ssl": true, "proxy": nil, "https-proxy": settings.Proxy, "noproxy": settings.NoProxy}
		if settings.UnsupportedTrust != "" {
			cfg["ca"] = "inline"
		}
		_ = json.NewEncoder(os.Stdout).Encode(cfg)
		return 0
	}
	proxyURL, err := url.Parse(os.Getenv("HTTPS_PROXY"))
	if err != nil || proxyURL.Host == "" {
		fmt.Println("no proxy in the environment")
		return 90
	}
	pool := x509.NewCertPool()
	bundle, err := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	if err != nil || !pool.AppendCertsFromPEM(bundle) {
		fmt.Println("no certificate bundle in the environment")
		return 91
	}
	if dump := os.Getenv("FASTVULN_TEST_DUMP"); dump != "" {
		for _, name := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "PIP_CERT", "NODE_EXTRA_CA_CERTS", "npm_config_cafile"} {
			if data, err := os.ReadFile(os.Getenv(name)); err == nil {
				_ = os.WriteFile(filepath.Join(dump, name), data, 0o600)
			}
		}
	}
	direct := os.Getenv("FASTVULN_TEST_DIRECT") != ""
	noProxy := strings.Split(os.Getenv("NO_PROXY"), ",")
	through := func(r *http.Request) (*url.URL, error) {
		if direct || slices.Contains(noProxy, r.URL.Hostname()) {
			return nil, nil
		}
		return proxyURL, nil
	}
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: through, TLSClientConfig: &tls.Config{RootCAs: pool}}}
	for _, u := range urls {
		resp, err := client.Get(u)
		if err != nil {
			fmt.Printf("error %v\n", err)
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		fmt.Printf("%d %s\n", resp.StatusCode, strings.ReplaceAll(string(body), "\n", " "))
	}
	fmt.Printf("trust %s active %s\n", os.Getenv("SSL_CERT_FILE"), os.Getenv(installproxy.ActiveEnv))
	fmt.Printf("noproxy %q same-proxy %v\n", os.Getenv("NO_PROXY"), os.Getenv("HTTPS_PROXY") == os.Getenv("HTTP_PROXY"))
	if os.Getenv("FASTVULN_TEST_PRINT_TRACE") == "1" {
		fmt.Printf("trace %q fastvuln %q\n", os.Getenv("TRACEPARENT"), os.Getenv(childTraceEnv))
	}
	var code int
	_, _ = fmt.Sscan(os.Getenv("FASTVULN_TEST_EXIT"), &code)
	return code
}

// proxyFixture is a TLS registry, a tool named npx that fetches from it, and
// the environment of a wrapper with the proxy on.
type proxyFixture struct {
	url   string
	roots string // the file SSL_CERT_FILE names: the registry's certificate
	// moved is where the registry redirects a path under /moved to.
	moved string
	mu    sync.Mutex
	got   []string // paths the registry was asked for
}

func (f *proxyFixture) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.got...)
}

func newProxyFixture(t *testing.T, cache string) *proxyFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in")
	}
	f := &proxyFixture{}
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.got = append(f.got, r.URL.Path)
		moved := f.moved
		f.mu.Unlock()
		if rest, ok := strings.CutPrefix(r.URL.Path, "/moved"); ok && moved != "" {
			http.Redirect(w, r, moved+rest+"?sig=signature", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "content of "+r.URL.Path)
	}))
	t.Cleanup(registry.Close)
	f.url = registry.URL

	dir := t.TempDir()
	// The roots of this test: the registry's certificate, as the system
	// roots hold the one of a real registry.
	roots := filepath.Join(dir, "roots.pem")
	f.roots = roots
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: registry.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	node := "#!/bin/sh\nif [ \"$1\" != -e ]; then shift; fi\nFASTVULN_TEST_TOOL=1 exec \"" + self + "\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "node"), []byte(node), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"npm", "npx"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/usr/bin/env node\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	wrapEnv(t, cache)
	t.Setenv("FASTVULN_SOURCES", "osv")
	t.Setenv("PATH", dir)
	t.Setenv("TMPDIR", dir)
	t.Setenv("SSL_CERT_FILE", roots)
	t.Setenv("FASTVULN_PROXY", "1")
	t.Setenv("FASTVULN_PROXY_HOSTS", "npm="+strings.TrimPrefix(registry.URL, "https://"))
	// The stand-in accepts artifact URLs as its arguments. Exercise the
	// download proxy in isolation, independent of the runner planner.
	t.Setenv("FASTVULN_HOOK", "0")
	t.Setenv("FASTVULN_MAX_AGE", "")
	t.Setenv("FASTVULN_TEST_EXIT", "")
	t.Setenv("FASTVULN_TEST_DIRECT", "")
	t.Setenv("FASTVULN_TEST_DUMP", "")
	t.Setenv("FASTVULN_TEST_EFFECTIVE_NPM_CAFILE", "")
	t.Setenv("FASTVULN_PROXY_DEBUG", "")
	t.Setenv("HOME", dir) // no .npmrc or pip.conf of the machine
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("VIRTUAL_ENV", "")
	t.Setenv("PIP_CONFIG_FILE", "")
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", installproxy.ActiveEnv,
		"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "PIP_CERT", "PIP_PROXY", "npm_config_cafile", "NODE_EXTRA_CA_CERTS",
		"npm_config_proxy", "npm_config_https_proxy", "npm_config_noproxy", "npm_config_userconfig", "npm_config_globalconfig", "npm_config_prefix"} {
		t.Setenv(name, "")
	}
	t.Setenv("NODE_EXTRA_CA_CERTS", roots)
	return f
}

// npx runs the npx wrapper on paths of the registry.
func (f *proxyFixture) npx(paths ...string) (code int, stdout, stderr string) {
	urls := make([]string, len(paths))
	for i, p := range paths {
		urls[i] = f.url + p
	}
	var out, errOut bytes.Buffer
	code = wrapAs("npx", "npx", "", urls, nil, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestWrapBehindProxyRefusesADownload(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	// The tool exits 0 although a download failed, as a tool that swallows
	// the error would.
	code, stdout, stderr := f.npx("/evil/-/evil-1.0.0.tgz", "/lodash/-/lodash-4.17.21.tgz", "/evil/-/evil-1.0.0.tgz")
	if code != fastvuln.ExitFindings {
		t.Errorf("exit %d; a refused download must not exit 0\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "403 ") || !strings.Contains(stdout, "200 content of /lodash/-/lodash-4.17.21.tgz") {
		t.Errorf("the tool saw:\n%s", stdout)
	}
	want := blockedHeader + "\n  malicious package in evil@1.0.0: MAL-2026-1 https://osv.dev/vulnerability/MAL-2026-1\n"
	if stderr != want {
		t.Errorf("stderr:\n%s\nwant (once, though asked twice):\n%s", stderr, want)
	}
	if got := f.asked(); len(got) != 1 || got[0] != "/lodash/-/lodash-4.17.21.tgz" {
		t.Errorf("the registry was asked for %v", got)
	}
	// The certificate files are gone with the command.
	_, trust, _ := strings.Cut(stdout, "trust ")
	trust, _, _ = strings.Cut(trust, " ")
	if trust == "" || !strings.Contains(trust, "fastvuln-proxy-") {
		t.Fatalf("the tool did not get the bundle of the proxy: %q", trust)
	}
	if _, err := os.Stat(filepath.Dir(trust)); !os.IsNotExist(err) {
		t.Errorf("%s is still there after the command: %v", filepath.Dir(trust), err)
	}
}

func TestWrapBehindProxyKeepsTheToolsExitCode(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	if code, stdout, stderr := f.npx("/lodash/-/lodash-4.17.21.tgz", "/lodash"); code != 0 || stderr != "" || !strings.Contains(stdout, "200 content of /lodash\n") {
		t.Errorf("a clean run: exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	t.Setenv("FASTVULN_TEST_EXIT", "7")
	if code, _, stderr := f.npx("/lodash/-/lodash-4.17.21.tgz"); code != 7 || stderr != "" {
		t.Errorf("the tool failed on its own: exit %d, stderr %q; want 7", code, stderr)
	}
	if code, _, stderr := f.npx("/evil/-/evil-1.0.0.tgz"); code != 7 || !strings.Contains(stderr, "MAL-2026-1") {
		t.Errorf("the tool failed after a refusal: exit %d, stderr %q; want its own 7 and the reason", code, stderr)
	}
}

func TestWrapBehindProxyPolicy(t *testing.T) {
	const vulnerable = "/lodash/-/lodash-4.17.20.tgz"
	t.Run("a vulnerability at the fatal severity is refused", func(t *testing.T) {
		f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
		code, _, stderr := f.npx(vulnerable)
		if code != fastvuln.ExitFindings || !strings.Contains(stderr, "critical vulnerability in lodash@4.17.20: GHSA-35jh") {
			t.Errorf("exit %d, stderr %q", code, stderr)
		}
	})
	t.Run("below it the download passes with one warning", func(t *testing.T) {
		f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
		t.Setenv("FASTVULN_FATAL_SEVERITY", "none")
		code, stdout, stderr := f.npx(vulnerable, vulnerable)
		if code != 0 || strings.Count(stdout, "200 ") != 2 {
			t.Errorf("exit %d, stdout %s", code, stdout)
		}
		if strings.Count(stderr, "fastvuln: critical vulnerability in lodash@4.17.20: GHSA-35jh") != 1 || strings.Contains(stderr, blockedHeader) {
			t.Errorf("stderr %q; want the warning once", stderr)
		}
	})
	t.Run("a stale database refuses every download", func(t *testing.T) {
		f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-3*time.Hour)))
		code, stdout, stderr := f.npx("/lodash/-/lodash-4.17.21.tgz", "/lodash")
		if code != fastvuln.ExitNoAnswer || !strings.Contains(stdout, "403 ") || !strings.Contains(stdout, "200 content of /lodash\n") {
			t.Errorf("exit %d, stdout %s", code, stdout)
		}
		if !strings.Contains(stderr, "fastvuln: database is stale") || !strings.Contains(stderr, "run `fastvuln sync`") {
			t.Errorf("stderr %q; want the message the wrappers print", stderr)
		}
		if got := f.asked(); len(got) != 1 || got[0] != "/lodash" {
			t.Errorf("the registry was asked for %v", got)
		}
	})
	t.Run("unless FASTVULN_ALLOW_STALE is set", func(t *testing.T) {
		f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-3*time.Hour)))
		t.Setenv("FASTVULN_ALLOW_STALE", "1")
		code, _, stderr := f.npx("/lodash/-/lodash-4.17.21.tgz", "/evil/-/evil-1.0.0.tgz")
		if code != fastvuln.ExitFindings || strings.Count(stderr, "(FASTVULN_ALLOW_STALE is set)") != 1 || !strings.Contains(stderr, "MAL-2026-1") {
			t.Errorf("exit %d, stderr %q; want one stale warning and malware still refused", code, stderr)
		}
		if got := f.asked(); len(got) != 1 {
			t.Errorf("the registry was asked for %v", got)
		}
	})
	t.Run("a missing database refuses every download", func(t *testing.T) {
		f := newProxyFixture(t, t.TempDir())
		t.Setenv("FASTVULN_ALLOW_STALE", "1")
		code, _, stderr := f.npx("/lodash/-/lodash-4.17.21.tgz")
		if code != fastvuln.ExitNoAnswer || !strings.Contains(stderr, "fastvuln: no local database; run `fastvuln sync`") || len(f.asked()) != 0 {
			t.Errorf("exit %d, stderr %q, registry asked %v", code, stderr, f.asked())
		}
	})
	t.Run("so does a database without the ecosystem", func(t *testing.T) {
		f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour))) // npm only
		t.Setenv("FASTVULN_PROXY_HOSTS", "pypi="+strings.TrimPrefix(f.url, "https://"))
		code, _, stderr := f.npx("/files/requests-2.31.0-py3-none-any.whl")
		if code != fastvuln.ExitNoAnswer || !strings.Contains(stderr, "no PyPI data") || len(f.asked()) != 0 {
			t.Errorf("exit %d, stderr %q, registry asked %v", code, stderr, f.asked())
		}
	})
	t.Run("an ambiguous version refuses even when the tool ignores it", func(t *testing.T) {
		f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
		t.Setenv("FASTVULN_TEST_EXIT", "42")
		code, stdout, stderr := f.npx("/lodash/-/lodash-1.0.0+oops+oops.tgz")
		if code != fastvuln.ExitNoAnswer || !strings.Contains(stdout, "403 ") || !strings.Contains(stderr, "cannot tell") || len(f.asked()) != 0 {
			t.Errorf("exit %d, stdout %q, stderr %q, registry paths %v", code, stdout, stderr, f.asked())
		}
	})
	t.Run("an uppercase URL cannot evade a lowercase finding", func(t *testing.T) {
		f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
		code, stdout, stderr := f.npx("/Lodash/-/Lodash-4.17.20.tgz")
		if code != fastvuln.ExitNoAnswer || !strings.Contains(stdout, "403 ") || !strings.Contains(stderr, `ambiguous npm name "Lodash"`) || !strings.Contains(stderr, "lodash@4.17.20") || len(f.asked()) != 0 {
			t.Errorf("exit %d, stdout %q, stderr %q, registry paths %v", code, stdout, stderr, f.asked())
		}
	})
	t.Run("FASTVULN_PROXY_HOSTS that does not parse stops the command", func(t *testing.T) {
		f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
		t.Setenv("FASTVULN_PROXY_HOSTS", "*.example.com")
		code, stdout, stderr := f.npx("/lodash")
		if code != fastvuln.ExitNoAnswer || stdout != "" || !strings.Contains(stderr, "FASTVULN_PROXY_HOSTS") {
			t.Errorf("exit %d, stdout %q, stderr %q; the tool must not run without the proxy it was asked for", code, stdout, stderr)
		}
	})
}

func TestJudgeProxyRefusesUnknownResults(t *testing.T) {
	wrapEnv(t, t.TempDir())
	for _, reason := range []fastvuln.Reason{fastvuln.ReasonUnparseableVersion, fastvuln.ReasonUnevaluableRange} {
		rep := &fastvuln.Report{Results: []fastvuln.Result{{
			Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Verdict: fastvuln.VerdictUnknown, Reason: reason,
		}}}
		if msg, err := judgeProxy(rep, "npm", io.Discard); msg != "" || err == nil || !strings.Contains(err.Error(), string(reason)) {
			t.Errorf("proxy judged %s as %q, %v", reason, msg, err)
		}
		if msg := judge(rep, "npm", io.Discard); msg != "" {
			t.Errorf("proxy-off judge changed for %s: %q", reason, msg)
		}
	}
}

func TestPreflightStopsAfterARefusalTheResolverTolerated(t *testing.T) {
	fixture := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	var stderr bytes.Buffer
	l := &cmdLog{}
	db := newInstallDB(l, &stderr)
	defer db.close()
	session, err := startProxySession("npm", filepath.Join(os.Getenv("PATH"), "npm"), nil, db, &stderr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.close()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(t.TempDir(), "package.json")
	if err := os.WriteFile(manifest, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan := &installPlan{ecosystem: "npm", backup: []string{manifest}, resolve: func(ctx context.Context, env []string) ([]fastvuln.Query, error) {
		if err := os.WriteFile(manifest, []byte("changed"), 0o600); err != nil {
			return nil, err
		}
		cmd := exec.CommandContext(ctx, self, fixture.url+"/evil/-/evil-1.0.0.tgz")
		cmd.Env = append(slices.Clone(env), "FASTVULN_TEST_TOOL=1")
		return nil, cmd.Run()
	}}
	code := checkInstallWithProxy(l, plan, db, session.environ(), session.through(&stderr), session)
	if code == 0 || session.finish(l, code, false, &stderr) != fastvuln.ExitFindings || !strings.Contains(stderr.String(), "MAL-2026-1") {
		t.Fatalf("preflight exit %d, stderr %q", code, &stderr)
	}
	if data, err := os.ReadFile(manifest); err != nil || string(data) != "{}" {
		t.Fatalf("manifest after refusal: %q, %v", data, err)
	}
}
func TestWrapBehindProxyRecordsOneEvent(t *testing.T) {
	cache := cacheRoot(t, time.Now().Add(-time.Hour))
	f := newProxyFixture(t, cache)
	t.Setenv("FASTVULN_NO_EVENTS", "")
	for _, tc := range []struct {
		name, childExit, hosts                 string
		wantExit, wantLogged, queries, malware int
		verdict                                events.ProxyVerdict
	}{
		{"refused with successful child", "0", os.Getenv("FASTVULN_PROXY_HOSTS"), fastvuln.ExitFindings, fastvuln.ExitFindings, 2, 1, events.ProxyRefused},
		{"refused with failed child", "7", os.Getenv("FASTVULN_PROXY_HOSTS"), 7, 7, 2, 1, events.ProxyRefused},
		{"proxy setup failed", "", "invalid", fastvuln.ExitNoAnswer, fastvuln.ExitNoAnswer, 0, 0, events.ProxyNoAnswer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := t.TempDir()
			t.Setenv("FASTVULN_LOG_DIR", logs)
			t.Setenv("FASTVULN_TEST_EXIT", tc.childExit)
			t.Setenv("FASTVULN_PROXY_HOSTS", tc.hosts)
			if code, _, stderr := f.npx("/evil/-/evil-1.0.0.tgz", "/lodash/-/lodash-4.17.21.tgz"); code != tc.wantExit {
				t.Fatalf("exit %d, stderr %s", code, stderr)
			}
			evs := logLines(t, logs)
			if len(evs) != 1 {
				t.Fatalf("got %d events, want 1", len(evs))
			}
			ev := evs[0]
			if ev.Kind != events.KindCheck || ev.Trigger != "install:npx" || ev.Exit == nil || *ev.Exit != tc.wantLogged ||
				ev.Queries != tc.queries || ev.Malware != tc.malware {
				t.Errorf("event %s: exit %v, queries %d, malware %d; want exit %d, queries %d, malware %d",
					ev.Kind, loggedExit(ev.Exit), ev.Queries, ev.Malware, tc.wantLogged, tc.queries, tc.malware)
			}
			a := newStatsAccumulator()
			a.add(ev)
			a.add(events.Event{Kind: events.KindCheck, Trigger: ev.Trigger, Proxy: "not a verdict"})
			summary := a.summary(time.Hour, 0)
			if ev.Proxy != tc.verdict || len(summary.Checks) != 1 ||
				summary.Checks[0].Exit[tc.wantExit] != 1 ||
				len(summary.Checks[0].ProxyVerdicts) != 1 || summary.Checks[0].ProxyVerdicts[tc.verdict] != 1 {
				t.Errorf("verdict %q and stats %+v; want exit %d and verdict %q", ev.Proxy, summary.Checks, tc.wantExit, tc.verdict)
			}
		})
	}
}

func loggedExit(code *int) any {
	if code == nil {
		return nil
	}
	return *code
}

func TestWrapBehindProxyRecordsWrapperExitOnOutputError(t *testing.T) {
	f := newProxyFixture(t, t.TempDir())
	t.Setenv("FASTVULN_TEST_EFFECTIVE_NPM_CAFILE", f.roots)
	logs := logEnv(t)
	if err := os.WriteFile(filepath.Join(os.Getenv("PATH"), "npx"), []byte("#!/bin/sh\nprintf 'once\\n'\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := wrap("npx", nil, nil, brokenToolOutput{}, &stderr); code != 127 {
		t.Fatalf("exit %d, stderr %s", code, &stderr)
	}
	evs := logLines(t, logs)
	if len(evs) != 1 || evs[0].Exit == nil || *evs[0].Exit != 127 ||
		evs[0].ChildExit == nil || *evs[0].ChildExit != 0 {
		t.Fatalf("want one event with wrapper exit 127 and child exit 0, got %+v", evs)
	}
}

type brokenToolOutput struct{}

func (brokenToolOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestWrapBehindProxyPreservesCallerTrace(t *testing.T) {
	f := newProxyFixture(t, t.TempDir())
	const caller = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"
	t.Setenv("TRACEPARENT", caller)
	t.Setenv(childTraceEnv, testParentTrace)
	t.Setenv("FASTVULN_TEST_PRINT_TRACE", "1")
	t.Setenv("FASTVULN_LOG_DIR", t.TempDir())
	for _, setting := range []string{"", "1"} {
		t.Run("opt-out="+setting, func(t *testing.T) {
			t.Setenv("FASTVULN_NO_EVENTS", setting)
			code, stdout, stderr := f.npx()
			if code != 0 {
				t.Fatalf("exit %d, stderr %s", code, stderr)
			}
			want := ""
			if setting == "1" {
				want = testParentTrace
			}
			if !strings.Contains(stdout, fmt.Sprintf("trace %q fastvuln %q\n", caller, want)) {
				t.Errorf("child trace context: %q", stdout)
			}
		})
	}
}

func TestProxyWanted(t *testing.T) {
	for _, tc := range []struct {
		proxy, active, https string
		want                 bool
	}{
		{"", "", "", false},
		{"0", "", "", false},
		{"1", "", "", true},
		{"true", "", "http://corp:3128", true},
		{"1", "http://127.0.0.1:4000", "http://127.0.0.1:4000", false}, // already behind one
		{"1", "http://127.0.0.1:4000", "http://corp:3128", true},       // the proxy variable was replaced since
		{"1", "http://127.0.0.1:4000", "", true},
	} {
		t.Setenv("FASTVULN_PROXY", tc.proxy)
		t.Setenv(installproxy.ActiveEnv, tc.active)
		t.Setenv("HTTPS_PROXY", tc.https)
		if got := proxyWanted("npx"); got != tc.want {
			t.Errorf("FASTVULN_PROXY=%q active=%q HTTPS_PROXY=%q: %v; want %v", tc.proxy, tc.active, tc.https, got, tc.want)
		}
	}
}

func TestNotes(t *testing.T) {
	var out bytes.Buffer
	n := &notes{out: &out, seen: map[string]bool{}}
	fmt.Fprintln(n, "fastvuln: low vulnerability in a@1")
	later := n.later()
	fmt.Fprintln(later, "fastvuln: low vulnerability in a@1") // said already
	fmt.Fprintln(later, "fastvuln: low vulnerability in b@1")
	fmt.Fprintln(later, "fastvuln: low vulnerability in b@1")
	if out.String() != "fastvuln: low vulnerability in a@1\n" {
		t.Fatalf("printed before flush: %q", out.String())
	}
	n.flush()
	n.flush()
	if want := "fastvuln: low vulnerability in a@1\nfastvuln: low vulnerability in b@1\n"; out.String() != want {
		t.Errorf("after flush: %q; want %q", out.String(), want)
	}
}

// The resolution step of the pre-install check runs with the environment
// it is given: behind the proxy when there is one.
func TestResolutionRunsWithTheGivenEnvironment(t *testing.T) {
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in")
	}
	script := "#!/bin/sh\necho \"proxy=$HTTPS_PROXY hook=$FASTVULN_HOOK\" > \"" + filepath.Join(dir, "env") + "\"\nprintf '%s' '" + lockJSON(map[string]string{"lodash": "4.17.21"}) + "' > package-lock.json\n"
	npm := filepath.Join(dir, "npm")
	if err := os.WriteFile(npm, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if err := os.WriteFile("package.json", []byte(`{"name":"t"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	plan, err := planNpm(npm, []string{"install", "lodash"}, nil)
	if err != nil || plan == nil {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	var stderr bytes.Buffer
	env := append(os.Environ(), "HTTPS_PROXY=http://127.0.0.1:4000")
	l := &cmdLog{}
	if code := checkInstallWithProxy(l, plan, nil, env, &stderr, nil); code != 0 {
		t.Fatalf("exit %d, stderr %s", code, stderr.String())
	}
	got, _ := os.ReadFile(filepath.Join(dir, "env"))
	if strings.TrimSpace(string(got)) != "proxy=http://127.0.0.1:4000 hook=0" {
		t.Errorf("the resolution ran with %q", got)
	}
}

// The database is opened and synced once per command, however many
// downloads the proxy decides on.
func TestInstallDBIsOpenedOnce(t *testing.T) {
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	var stderr bytes.Buffer
	db := newInstallDB(&cmdLog{}, &stderr)
	defer db.close()
	s := &proxySession{db: db, notes: &notes{out: &stderr, seen: map[string]bool{}}}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reason, err := s.decide(context.Background(), []installproxy.Artifact{{Ecosystem: "npm", Name: "evil", Version: "1.0.0"}})
			if err != nil || !strings.Contains(reason, "MAL-2026-1") {
				t.Errorf("decide = %q, %v", reason, err)
			}
		}()
	}
	wg.Wait()
	first := db.db
	if _, err := db.check([]fastvuln.Query{{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}}); err != nil {
		t.Fatal(err)
	}
	if db.db != first || first == nil {
		t.Error("the pre-install check opened the database again")
	}
	if s.merged.Summary.Queries != 16 || s.merged.Summary.Malware != 16 {
		t.Errorf("merged summary %+v", s.merged.Summary)
	}
	db.close()
	if _, err := s.decide(context.Background(), []installproxy.Artifact{{Ecosystem: "npm", Name: "evil", Version: "1.0.0"}}); err == nil {
		t.Error("a decision after the command is over must be an error, which the proxy refuses on")
	}
}

func TestProxyAikidoDownloadAndScopedException(t *testing.T) {
	const pkg = "fixture-feed-only"
	const artifact = "/" + pkg + "/-/" + pkg + "-1.0.0.tgz"
	const notice = `suppressed "AIKIDO-MALWARE"`
	for _, tc := range []struct {
		name, scope, coverage string
		wantExit              int
		suppressed            bool
	}{
		{"feed only", "", "osv", fastvuln.ExitFindings, false},
		{"feed before missing OSV", "", "missing", fastvuln.ExitFindings, false},
		{"unscoped exception does not suppress malware", "\n", "osv", fastvuln.ExitFindings, false},
		{"scoped shim exception", "ecosystem = \"npm\"\npackage = \"" + pkg + "\"\nversion = \"1.0.0\"", "osv", fastvuln.ExitClean, true},
		{"scoped exception does not replace OSV", "ecosystem = \"npm\"\npackage = \"" + pkg + "\"\nversion = \"1.0.0\"", "missing", fastvuln.ExitNoAnswer, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.coverage == "osv" {
				root = cacheRoot(t, time.Now())
			}
			f := newProxyFixture(t, root)
			t.Chdir(t.TempDir())
			t.Setenv("FASTVULN_SOURCES", defaultSources)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/malware_predictions.json":
					fmt.Fprintf(w, `[{"package_name":%q,"version":"1.0.0","reason":"MALWARE"}]`, pkg)
				case "/malware_pypi.json":
					_, _ = io.WriteString(w, `[{"package_name":"fixture-pypi","version":"1.0.0","reason":"MALWARE"}]`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			a := fastvuln.Aikido{BaseURL: server.URL, Client: &http.Client{Transport: http.DefaultTransport}}
			config := aikidoConfig
			aikidoConfig = func() fastvuln.Aikido { return a }
			t.Cleanup(func() { aikidoConfig = config })
			feed, err := fastvuln.Open(fastvuln.Options{CacheDir: root, Name: fastvuln.AikidoName})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := feed.SyncAikido(t.Context(), a, fastvuln.SyncOptions{}); err != nil {
				t.Fatal(err)
			}
			var shim string
			if tc.scope != "" {
				dir := t.TempDir()
				shim = filepath.Join(dir, "npx")
				writeTestPolicy(t, filepath.Join(dir, ".fastvuln-policy.toml"), fmt.Sprintf(
					"[[exceptions]]\nid = %q\nreason = \"Reviewed fixture\"\nexpires = %q\n%s\n",
					fastvuln.AikidoFindingID, time.Now().UTC().AddDate(0, 0, 7).Format(time.DateOnly), tc.scope,
				))
			}
			logs := logEnv(t)
			var out, stderr bytes.Buffer
			code := wrapAs("npx", "npx", shim, []string{f.url + artifact}, nil, &out, &stderr)
			if code != tc.wantExit || (len(f.asked()) > 0) != (tc.wantExit == fastvuln.ExitClean) {
				status, _, _ := strings.Cut(out.String(), "\n")
				t.Fatalf("exit %d, first response %q, stderr %q, registry requests %v", code, status, &stderr, f.asked())
			}
			msg := stderr.String()
			if tc.suppressed != strings.Contains(msg, notice) {
				t.Fatalf("suppression notice in %q, want %v", msg, tc.suppressed)
			}
			if !tc.suppressed && !strings.Contains(msg, "malicious package in "+pkg+"@1.0.0: "+fastvuln.AikidoFindingID) {
				t.Fatalf("missing feed finding: %q", msg)
			}
			if tc.coverage == "missing" {
				coverage := strings.Index(msg, "no local database")
				if coverage < 0 || !tc.suppressed && coverage < strings.Index(msg, fastvuln.AikidoFindingID) {
					t.Fatalf("want missing OSV after feed findings: %q", msg)
				}
			}
			evs := logLines(t, logs)
			if len(evs) != 1 {
				t.Fatalf("want one event, got %d", len(evs))
			}
			ev := evs[0]
			if ev.Exit == nil || *ev.Exit != tc.wantExit || ev.ChildExit == nil || *ev.ChildExit != 0 ||
				ev.Queries != 1 || ev.Vulnerable != 0 || ev.Malware != 0 || len(ev.Severities) != 0 {
				t.Fatalf("wrong exit or feed finding leaked into OSV counts: %+v", ev)
			}
		})
	}
}

func TestNestedYarnChecksRoutingBeforeHandoff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in")
	}
	for _, tc := range []struct {
		name, networkSettings string
		want                  int
	}{
		{"per-host override", `{}`, fastvuln.ExitNoAnswer},
		{"inherited proxy", "null", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			const proxy = "http://127.0.0.1:1"
			dist := filepath.Join(dir, "cli-dist")
			if err := os.MkdirAll(filepath.Join(dist, "bin"), 0o700); err != nil {
				t.Fatal(err)
			}
			yarn := filepath.Join(dist, "bin", "yarn.js")
			if err := os.WriteFile(yarn, []byte("#!/usr/bin/env node\n/* eslint-disable */\n//prettier-ignore\n(()=>{})();\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dist, "package.json"), []byte(`{"name":"@yarnpkg/cli-dist","version":"4.12.0","bin":{"yarn":"bin/yarn.js"}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(yarn, filepath.Join(dir, "yarn")); err != nil {
				t.Fatal(err)
			}
			script := `#!/bin/sh
shift
if [ "$1" = config ]; then
  printf '%s\n' '{"key":"enableStrictSsl","effective":true}' \
    '{"key":"networkSettings","effective":` + tc.networkSettings + `}'
  printf '{"key":"httpProxy","effective":"%s"}\n' "$YARN_HTTP_PROXY"
  printf '{"key":"httpsProxy","effective":"%s"}\n' "$YARN_HTTPS_PROXY"
  exit 0
fi
printf 'ran' > installed
`
			if err := os.WriteFile(filepath.Join(dir, "node"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			code, stderr := (proc{args: []string{"yarn", "install"}, dir: dir, logs: t.TempDir(), env: []string{
				"PATH=" + dir, "HOME=" + dir, "FASTVULN_PROXY=1", installproxy.ActiveEnv + "=" + proxy,
				"YARN_HTTP_PROXY=" + proxy, "YARN_HTTPS_PROXY=" + proxy, "NODE_OPTIONS=",
			}}).run(t)
			if code != tc.want {
				t.Errorf("exit %d, want %d: %s", code, tc.want, stderr)
			}
			_, err := os.Stat(filepath.Join(dir, "installed"))
			if tc.want != 0 {
				if !os.IsNotExist(err) || !strings.Contains(stderr, "Yarn networkSettings") {
					t.Fatalf("unsafe Yarn handoff: marker %v, stderr %q", err, stderr)
				}
			} else if err != nil {
				t.Fatalf("safe nested tool did not run: %v", err)
			}
		})
	}
}

func TestProxyOffNativeManagerKeepsOriginalTrace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in")
	}
	for _, tool := range []string{"pnpm", "yarn", "bun", "poetry"} {
		t.Run(tool, func(t *testing.T) {
			dir := t.TempDir()
			const trace = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"
			if err := os.WriteFile(filepath.Join(dir, tool), []byte("#!/bin/sh\nprintf '%s' \"$FASTVULN_TRACEPARENT\" >&2\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			code, stderr := (proc{args: []string{tool, "install"}, dir: dir, logs: t.TempDir(), env: []string{
				"PATH=" + dir, "FASTVULN_PROXY=", childTraceEnv + "=" + trace,
			}}).run(t)
			if code != 0 || stderr != trace {
				t.Fatalf("proxy-off child: exit %d, trace %q, want %q", code, stderr, trace)
			}
		})
	}
}
