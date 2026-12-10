package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NSXBet/fastvuln/apps/cli/internal/installproxy"
	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// The install proxy (FASTVULN_PROXY=1, ADR-0017): a wrapper starts a local
// HTTPS proxy for the lifetime of its command and runs the package manager
// behind it. The pre-install check reads what a command says it will
// install; the proxy sees what it downloads, whatever asked for it: npx and
// uvx, a lifecycle script, a dependency the resolution did not show. A
// download of a version the policy refuses (judge) gets a 403 and the
// wrapper prints why once the tool has exited, because most tools do not
// print the body of a 403.
//
// It is opt-in and only as good as the tool's obedience: a version already
// in the tool's cache is not downloaded, so the proxy never sees it. The
// pre-install check stays for that reason.

// proxyWanted reports FASTVULN_PROXY=1, unless this command already runs
// behind the proxy of a wrapper above it (npm running a script that calls
// npx): that proxy sees its downloads too.
func proxyWanted(tool string) bool {
	if !on(os.Getenv("FASTVULN_PROXY")) {
		return false
	}
	outer := os.Getenv(installproxy.ActiveEnv)
	if tool == "yarn" {
		return outer == "" || outer != os.Getenv("YARN_HTTPS_PROXY") || outer != os.Getenv("YARN_HTTP_PROXY")
	}
	return outer == "" || outer != os.Getenv("HTTPS_PROXY")
}

// Yarn's per-host network settings can bypass a top-level inherited proxy.
// Check the effective settings before the early handoff to the real tool.
func validateInheritedYarnProxy(bin string, args []string, env installproxy.Env) error {
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	if end := slices.Index(args, "--"); end >= 0 {
		args = args[:end]
	}
	config, err := installproxy.ReadManagerSettings(context.Background(), env, dir, bin, "yarn", args)
	if err != nil {
		return err
	}
	if err := validateProxyTrust("yarn", args, env, config); err != nil {
		return err
	}
	outer := env.Get(installproxy.ActiveEnv)
	if outer == "" || config.Proxy != outer || config.HTTPProxy != outer {
		return errors.New("effective Yarn HTTP and HTTPS proxies do not match the inherited install proxy")
	}
	return nil
}

// proxySession is the proxy of one command and what it decided.
type proxySession struct {
	db       *installDB
	proxy    *installproxy.Proxy
	trust    *installproxy.Trust
	env      []string
	notes    *notes
	precheck *fastvuln.Report // set by the wrapper, not by proxy decisions

	mu     sync.Mutex
	merged *fastvuln.Report // every decision as one report, for the metrics log
}

func startProxySession(tool, bin string, args []string, db *installDB, stderr io.Writer, npmConfig *installproxy.NpmInstallSettings) (*proxySession, error) {
	env := installproxy.Env(packageManagerEnv())
	extra, err := installproxy.ParseHosts(os.Getenv("FASTVULN_PROXY_HOSTS"))
	if err != nil {
		return nil, fmt.Errorf("FASTVULN_PROXY_HOSTS: %w", err)
	}
	// What the user had configured, read before anything is changed: the
	// proxy keeps it working (its own requests go out through the proxy of
	// the user, and the command still trusts the roots it trusted).
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	if end := slices.Index(args, "--"); end >= 0 {
		args = args[:end]
	}
	location, _ := flagValue(args, "--location")
	npmGlobal := location == "global" || slices.ContainsFunc(args, func(arg string) bool {
		return arg == "-g" || arg == "--global" || arg == "--global=true"
	})
	if npmConfig != nil {
		npmGlobal = npmConfig.Global
	}
	user := installproxy.ReadSettings(env, dir, npmGlobal)
	if nativeCheckTool(tool) {
		user.Manager, err = installproxy.ReadManagerSettings(db.ctx, env, dir, bin, tool, args)
		if err != nil {
			return nil, err
		}
	}
	if npmConfig != nil {
		user.Npm, err = npmConfig.Network(dir)
		if err != nil {
			return nil, err
		}
	} else if tool == "npm" || tool == "npx" {
		npm := bin
		if tool == "npx" {
			npm = pairedNpm(bin)
		}
		user.Npm, err = installproxy.ReadNpmSettings(db.ctx, env, dir, npm, npmGlobal)
		if err != nil {
			return nil, err
		}
	}
	if err := validateProxyTrust(tool, args, env, user.For(tool)); err != nil {
		return nil, err
	}
	if tool == "pip" {
		sub, _ := pipSubcommand(args)
		ctx, cancel := context.WithTimeout(db.ctx, 5*time.Second)
		user.Pip.Proxy, err = readPipUpstream(ctx, bin, sub, env)
		cancel()
		if err != nil {
			return nil, err
		}
	}
	upstream, err := installproxy.UpstreamProxy(env, user.For(tool))
	if err != nil {
		return nil, err
	}
	user.DefaultRoots, err = installproxy.ReadDefaultRoots(db.ctx, env, dir, bin, tool, args, user)
	if err != nil {
		return nil, err
	}
	roots, err := installproxy.RootPool(env, user, tool)
	if err != nil {
		return nil, err
	}
	if err := db.ctx.Err(); err != nil {
		return nil, err
	}
	s := &proxySession{db: db, notes: &notes{out: stderr, seen: map[string]bool{}}}
	cfg := installproxy.Config{Hosts: append(installproxy.DefaultHosts(), extra...), Decide: s.decide, Upstream: upstream, Roots: roots}
	cfg.Recorder = events.FromContext(db.ctx)
	if on(os.Getenv("FASTVULN_PROXY_DEBUG")) {
		cfg.Logf = func(format string, args ...any) {
			fmt.Fprintf(stderr, "fastvuln proxy: "+format+"\n", args...)
		}
	}
	if s.proxy, err = installproxy.Start(cfg); err != nil {
		return nil, err
	}
	if s.trust, err = installproxy.WriteTrust(env, user, tool, s.proxy.Authority().CertPEM()); err != nil {
		_ = s.proxy.Close()
		return nil, err
	}
	// Only the environment of the command is changed, never the one of
	// this process: its own requests (the database sync) do not go through
	// the proxy it runs.
	s.env = installproxy.ChildEnv(env, s.proxy.URL(), s.trust, cfg.Hosts, user)
	return s, nil
}

// npx ships with npm. Use its own npm-cli.js when npx is a symlink to the
// installed entry point. For a launcher pair (such as mise), use the npm
// launcher next to it, never an unrelated npm found elsewhere on PATH.
func pairedNpm(bin string) string {
	if entry, err := filepath.EvalSymlinks(bin); err == nil && filepath.Base(entry) == "npx-cli.js" {
		return filepath.Join(filepath.Dir(entry), "npm-cli.js")
	}
	return filepath.Join(filepath.Dir(bin), "npm"+filepath.Ext(bin))
}

func validateProxyTrust(tool string, args []string, env installproxy.Env, config installproxy.ToolConfig) error {
	unsupported := config.UnsupportedTrust
	var flags []string
	switch tool {
	case "npm", "npx", "pnpm", "yarn":
		flags = []string{"--ca", "--cafile", "--userconfig", "--globalconfig", "--prefix", "-C", "--strict-ssl", "--no-strict-ssl"}
		if config.CAFile == "" && (env.Get("SSL_CERT_FILE") != "" || env.Get("SSL_CERT_DIR") != "") {
			for _, option := range []string{"--use-openssl-ca", "--use-system-ca"} {
				if strings.Contains(env.Get("NODE_OPTIONS"), option) {
					unsupported = "NODE_OPTIONS with OpenSSL roots"
				}
			}
		}
	case "pip":
		flags = []string{"--cert", "--client-cert", "--isolated", "--python"}
		if env.Get("PIP_CLIENT_CERT") != "" {
			unsupported = "PIP_CLIENT_CERT"
		}
	case "uv", "uvx":
		if env.Get("SSL_CERT_DIR") != "" {
			unsupported = "SSL_CERT_DIR"
		}
	}
	for _, arg := range args {
		if arg == "--" {
			break
		}
		flag, _, _ := strings.Cut(arg, "=")
		if slices.Contains(flags, flag) {
			unsupported = flag
			break
		}
	}
	if nativeCheckTool(tool) && (env.Get("NODE_TLS_REJECT_UNAUTHORIZED") == "0" || env.Get("GIT_SSL_NO_VERIFY") == "1") {
		unsupported = "TLS verification disabled in the environment"
	}
	if unsupported != "" {
		return fmt.Errorf("cannot preserve registry TLS trust with %s", unsupported)
	}
	return nil
}

// environ is the environment of a command run behind the proxy; nil, the
// default package manager environment, without one.
func (s *proxySession) environ() []string {
	if s == nil {
		return nil
	}
	return s.env
}

// through is where the pre-install check writes: stderr, remembered so the
// proxy does not repeat a warning.
func (s *proxySession) through(stderr io.Writer) io.Writer {
	if s == nil {
		return stderr
	}
	return s.notes
}

func (s *proxySession) close() {
	_ = s.proxy.Close()
	_ = s.trust.Remove()
}

// decide is the proxy's Decider: the policy of the pre-install check, on
// one download. A missing or stale database refuses with the message the
// wrappers print. Warnings are kept until the tool has exited.
func (s *proxySession) decide(_ context.Context, candidates []installproxy.Artifact) (string, error) {
	queries := make([]fastvuln.Query, len(candidates))
	for i, c := range candidates {
		queries[i] = fastvuln.Query{Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version}
	}
	rep, err := s.db.answer(queries)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	if s.merged == nil {
		s.merged = &fastvuln.Report{SchemaVersion: rep.SchemaVersion}
	}
	addInstallReport(s.merged, rep)
	s.mu.Unlock()
	ecosystem := candidates[0].Ecosystem
	notices := s.notes.later()
	writeSuppressed(notices, rep)
	warnSources(notices, rep)
	msg, err := judgeProxy(rep, ecosystem, notices)
	if err == nil && msg != "" && ecosystem == "npm" && len(rep.Results) > 1 {
		// If only a case variant is blocked, the download is ambiguous:
		// we cannot tell which spelling a case-insensitive mirror serves.
		exact := *rep
		exact.Results = rep.Results[:1]
		if exactMsg, _ := judgeProxy(&exact, ecosystem, io.Discard); exactMsg == "" {
			return "", fmt.Errorf("ambiguous npm name %q: %s", candidates[0].Name, msg)
		}
	}
	return msg, err
}

func addInstallReport(dst, src *fastvuln.Report) {
	dst.Database = src.Database
	if src.PrimaryError != nil {
		dst.PrimaryError = src.PrimaryError
	}
	dst.Results = append(dst.Results, src.Results...)
	dst.Summary.Queries += src.Summary.Queries
	dst.Summary.Vulnerable += src.Summary.Vulnerable
	dst.Summary.Malware += src.Summary.Malware
	dst.Summary.Unknown += src.Summary.Unknown
}

// judgeProxy distinguishes a policy finding from the absence of a verdict.
// The shared judge keeps its existing behavior when the proxy is off.
func judgeProxy(rep *fastvuln.Report, ecosystem string, stderr io.Writer) (string, error) {
	if msg := judge(rep, ecosystem, stderr); msg != "" {
		if strings.HasPrefix(msg, blockedHeader+"\n") {
			return msg, nil
		}
		return "", errors.New(msg)
	}
	for _, r := range rep.Results {
		if r.Verdict != fastvuln.VerdictVulnerable && r.Verdict != fastvuln.VerdictNotVulnerable {
			return "", fmt.Errorf("unknown verdict for %s@%s (%s)", r.Name, r.Version, r.Reason)
		}
	}
	return "", nil
}

// finish prints what the proxy kept back (warnings, then why downloads
// were refused), folds the decisions into the command's metrics and returns the
// exit code of the command: code, but never 0 when a download was refused.
// ranTool says code is the tool's own exit code, which is kept when it
// failed; a refusal during the resolution step exits as findings do.
func (s *proxySession) finish(l *cmdLog, code int, ranTool bool, stderr io.Writer) int {
	if s == nil {
		return code
	}
	// Close waits for the decisions in flight: after it nothing reads the
	// database and the list of refusals is final. The database is closed
	// later still (wrapAs), and a decision that outlived the wait would
	// find it locked, not gone (installDB.answer).
	stuck := s.proxy.Close()
	s.notes.flush()
	refusals := s.proxy.Refusals()
	for _, line := range s.proxy.Unchecked() {
		fmt.Fprintf(stderr, "fastvuln: not checked: %s\n", line)
	}
	var blocked, other []string
	noAnswer := stuck != nil
	seen := map[string]bool{}
	for _, r := range refusals {
		noAnswer = noAnswer || r.NoAnswer
		if seen[r.Reason] {
			continue // a tool may ask for the same file again
		}
		seen[r.Reason] = true
		if lines, ok := strings.CutPrefix(r.Reason, blockedHeader+"\n"); ok {
			blocked = append(blocked, lines)
		} else {
			other = append(other, r.Reason)
		}
	}
	for _, msg := range other {
		fmt.Fprintln(stderr, msg)
	}
	if len(blocked) > 0 {
		fmt.Fprintln(stderr, blockedHeader+"\n"+strings.Join(blocked, "\n"))
	}
	s.mu.Lock()
	merged := s.precheck
	if s.merged != nil {
		if merged == nil {
			merged = &fastvuln.Report{SchemaVersion: s.merged.SchemaVersion}
		}
		addInstallReport(merged, s.merged)
	}
	s.mu.Unlock()
	s.db.recordMetrics(l, merged)
	switch {
	case noAnswer:
		l.ev.Proxy = events.ProxyNoAnswer
	case len(refusals) > 0:
		l.ev.Proxy = events.ProxyRefused
	default:
		l.ev.Proxy = events.ProxyNoRefusal
	}
	if stuck != nil {
		// A download was still being judged: whether it was refused is not
		// known, so the command is not reported as clean.
		fmt.Fprintf(stderr, "fastvuln: %v\n", stuck)
	}
	if noAnswer || code == fastvuln.ExitNoAnswer && !ranTool {
		return fastvuln.ExitNoAnswer
	}
	if len(refusals) > 0 && (code == 0 || !ranTool) {
		return fastvuln.ExitFindings
	}
	return code
}

// notes prints each line once per command. The pre-install check and the
// proxy judge the same packages, and the proxy judges a package once per
// file it downloads.
type notes struct {
	mu   sync.Mutex
	out  io.Writer
	seen map[string]bool
	held []string
}

// Write prints p now and remembers its lines: what the pre-install check
// already said, the proxy does not say again.
func (n *notes) Write(p []byte) (int, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, line := range strings.Split(string(p), "\n") {
		n.seen[line] = true
	}
	return n.out.Write(p)
}

// later returns a writer that keeps the lines not seen yet until flush:
// the proxy must not write into the middle of the tool's output.
func (n *notes) later() io.Writer { return notesLater{n} }

type notesLater struct{ n *notes }

func (w notesLater) Write(p []byte) (int, error) {
	w.n.mu.Lock()
	defer w.n.mu.Unlock()
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if line != "" && !w.n.seen[line] {
			w.n.seen[line] = true
			w.n.held = append(w.n.held, line)
		}
	}
	return len(p), nil
}

func (n *notes) flush() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, line := range n.held {
		fmt.Fprintln(n.out, line)
	}
	n.held = nil
}

// sharedWriter makes w safe to write from the proxy's goroutines while a
// child writes to it too. A file already is, and has to stay a file: the
// child then inherits it, terminal included.
func sharedWriter(w io.Writer) io.Writer {
	if _, ok := w.(*os.File); ok {
		return w
	}
	return &lockedWriter{w: w}
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// runTool runs the real tool as a child with env and returns the wrapper's
// code and the child's exit status, if known. An I/O error can change the
// former without changing the latter. execTool replaces this process,
// which a command behind the proxy cannot do: the proxy has to outlive
// the tool. Signals sent to this process are passed on. A signal typed
// at a terminal reaches the child
// twice (the terminal sends it to both); tools take that as one.
func runTool(ctx context.Context, bin, name string, args, env []string, stdin io.Reader, stdout, stderr io.Writer) (int, *int) {
	cmd := exec.Command(bin, args...)
	cmd.Args[0] = name
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, forwardedSignals...)
	defer signal.Stop(sigs)
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(stderr, "fastvuln: install interrupted: %v\n", err)
		return fastvuln.ExitNoAnswer, nil
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(stderr, "fastvuln: %v\n", err)
		return 127, nil
	}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-sigs:
				_ = cmd.Process.Signal(sig)
			case <-done:
				return
			}
		}
	}()
	err := cmd.Wait()
	close(done)
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code := exitStatus(exit)
		return code, &code
	}
	var status *int
	if cmd.ProcessState != nil {
		code := cmd.ProcessState.ExitCode()
		status = &code
	}
	if err != nil {
		fmt.Fprintf(stderr, "fastvuln: %v\n", err)
		return 127, status
	}
	return 0, status
}
