package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/oci"
)

// logEnv turns the log on, in a directory of the test's own, whatever the
// environment running the tests says, and returns the directory.
func logEnv(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "logs")
	t.Setenv("FASTVULN_NO_EVENTS", "")
	t.Setenv("FASTVULN_LOG_DIR", dir)
	t.Setenv("FASTVULN_TIMINGS", "")
	return dir
}

// readLogs is every byte of the metrics log in dir.
func readLogs(t *testing.T, dir string) string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "events-*.jsonl"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no log in %s: %v", dir, err)
	}
	var b strings.Builder
	for _, n := range names {
		data, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
	}
	return b.String()
}

func logLines(t *testing.T, dir string) []events.Event {
	t.Helper()
	evs, bad, err := events.Read(dir, time.Time{})
	if err != nil || bad != 0 {
		t.Fatalf("read log: %v, %d bad", err, bad)
	}
	return evs
}

func TestMetricsPreparationDoesNotUseIOBudget(t *testing.T) {
	logs := logEnv(t)
	trace := processTrace
	prepared := make(chan struct{})
	processTrace = func() events.Trace {
		defer close(prepared)
		// Model a scheduler pause during metadata preparation. No storage
		// operation has started, so it must still get its full I/O budget.
		time.Sleep(125 * time.Millisecond)
		return trace()
	}
	t.Cleanup(func() {
		<-prepared
		processTrace = trace
	})

	ev := events.Event{Kind: events.KindCheck, At: time.Now()}
	emit(logs, &ev, io.Discard)
	if got := logLines(t, logs); len(got) != 1 {
		t.Fatalf("append after delayed metadata: got %d records, want 1", len(got))
	}
}

type blockedTimingsWriter struct {
	started chan string
	unblock chan struct{}
}

func (w blockedTimingsWriter) Write(p []byte) (int, error) {
	w.started <- string(p)
	<-w.unblock
	return len(p), nil
}

func TestMetricsTimingsWithBlockedWriter(t *testing.T) {
	logs := logEnv(t)
	t.Setenv("FASTVULN_TIMINGS", "1")
	t.Setenv("FASTVULN_SOURCES", "osv")
	t.Setenv("FASTVULN_SYNC", "0")
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	w := blockedTimingsWriter{started: make(chan string, 1), unblock: make(chan struct{})}
	defer close(w.unblock)

	returned := make(chan int, 1)
	go func() {
		returned <- check([]string{"--cache-dir", root, "npm", "lodash", "4.17.20"}, nil, io.Discard, w)
	}()
	select {
	case output := <-w.started:
		if !strings.Contains(output, "check.lookup") {
			t.Fatalf("expected timings output, got %q", output)
		}
	case <-time.After(time.Second):
		t.Fatal("timings never reached the writer")
	}
	select {
	case code := <-returned:
		if code != fastvuln.ExitFindings {
			t.Fatalf("exit %d, want findings", code)
		}
	case <-time.After(time.Second):
		t.Fatal("command did not return while the timings writer was blocked")
	}
	if got := logLines(t, logs); len(got) != 1 {
		t.Fatalf("blocked timings writer: got %d log records, want 1", len(got))
	}
}

// The log of a check for a named package holds neither the package, nor
// its version, nor the cache directory, nor the home directory.
func TestLogPrivacy(t *testing.T) {
	logs := logEnv(t)
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	var out, errOut bytes.Buffer
	if code := check([]string{"--cache-dir", root, "npm", "lodash", "4.17.20"}, nil, &out, &errOut); code != fastvuln.ExitFindings {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	log := readLogs(t, logs)
	home, _ := os.UserHomeDir()
	for _, secret := range []string{"lodash", "4.17.20", root, filepath.Base(filepath.Dir(root)), home} {
		if secret != "" && strings.Contains(log, secret) {
			t.Errorf("log contains %q:\n%s", secret, log)
		}
	}
	evs := logLines(t, logs)
	if len(evs) != 1 {
		t.Fatalf("%d lines, want 1", len(evs))
	}
	ev := evs[0]
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(ev.TraceID) || !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(ev.SpanID) {
		t.Fatalf("trace %q span %q", ev.TraceID, ev.SpanID)
	}
	if ev.ProcessUs < ev.DurationUs || ev.OS == "" || ev.Arch == "" || ev.FastvulnVersion == "" || ev.Severities["critical"] != 1 {
		t.Fatalf("line %+v", ev)
	}
	names := make([]string, 0, len(ev.Spans))
	for _, s := range ev.Spans {
		names = append(names, string(s.Name))
	}
	if got := strings.Join(names, " "); got != "flags db.locate check db.open check.lookup db.close report.render" {
		t.Fatalf("spans %s", got)
	}
	if fi, err := os.Stat(logs); err != nil || (fi.Mode().Perm() != 0o700 && os.PathSeparator == '/') {
		t.Fatalf("logs dir %v %v", fi.Mode(), err)
	}
}

func TestPolicyReportMetrics(t *testing.T) {
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	project := t.TempDir()
	policy := filepath.Join(project, "policy.toml")
	installTestPolicy(t, policy)
	writeTestPolicy(t, filepath.Join(project, "package-lock.json"), lockJSON(map[string]string{"lodash": "3.0.0"}))
	for _, command := range []string{"check", "scan"} {
		t.Run(command, func(t *testing.T) {
			logs := logEnv(t)
			t.Setenv("FASTVULN_SYNC", "0")
			args := []string{"--cache-dir", root, "--schema-version", "2", "--policy", policy}
			var out, stderr bytes.Buffer
			var code int
			if command == "check" {
				code = check(append(args, "npm", "lodash", "3.0.0"), nil, &out, &stderr)
			} else {
				code = scan(append(args, project), &out, &stderr)
			}
			if code != fastvuln.ExitClean || !strings.Contains(stderr.String(), `suppressed "GHSA-35jh"`) {
				t.Fatalf("exit %d, stderr: %s", code, &stderr)
			}
			var rep fastvuln.Report
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.SchemaVersion != fastvuln.PolicySchemaVersion || len(rep.Suppressed) != 1 {
				t.Fatalf("invalid policy report: %v, stdout: %s", err, &out)
			}
			log := readLogs(t, logs)
			for _, private := range []string{"GHSA-35jh", "GHSA-old", "lodash", "Scoped acceptance", policy} {
				if strings.Contains(log, private) {
					t.Errorf("metrics contain %q: %s", private, log)
				}
			}
			evs := logLines(t, logs)
			if len(evs) != 1 || evs[0].Exit == nil || *evs[0].Exit != code || len(evs[0].Severities) != 0 {
				t.Fatalf("want one clean event with no findings, got %+v", evs)
			}
			for _, span := range evs[0].Spans {
				if span.Name == events.SpanReportRender {
					for _, attr := range span.Attrs() {
						if attr.Key == events.AttrJSON && attr.Any() == true {
							return
						}
					}
				}
			}
			t.Fatal("missing report.render span with json=true")
		})
	}
}

// A command that fails before it has an answer still writes its line, with
// an error code; a usage error keeps no text, since it may quote input.
func TestLogEarlyFailure(t *testing.T) {
	logs := logEnv(t)
	root := t.TempDir()
	// The database directory is a file: reading its state fails.
	if err := os.WriteFile(filepath.Join(root, fastvuln.DefaultName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := check([]string{"--cache-dir", root, "npm", "lodash", "4.17.20"}, nil, &out, &errOut); code != fastvuln.ExitNoAnswer {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if code := check([]string{"--cache-dir", root, "--stdin"}, strings.NewReader(`[{"ecosystem":"npm","name":"lodash"}]`), &out, &errOut); code != fastvuln.ExitNoAnswer {
		t.Fatalf("bad stdin: exit %d", code)
	}
	if code := scan([]string{"--cache-dir", root, filepath.Join(root, "none")}, &out, &errOut); code != fastvuln.ExitNoAnswer {
		t.Fatalf("scan: exit %d", code)
	}
	evs := logLines(t, logs)
	if len(evs) != 3 {
		t.Fatalf("%d lines, want 3", len(evs))
	}
	if ev := evs[0]; ev.ErrorCode != events.ErrDisk || ev.Exit == nil || *ev.Exit != 2 || ev.Database != "" {
		t.Fatalf("failed check: %+v", ev)
	}
	if ev := evs[1]; ev.ErrorCode != events.ErrUsage {
		t.Fatalf("bad input: %+v", ev)
	}
	if ev := evs[2]; ev.ErrorCode == "" {
		t.Fatalf("failed scan: %+v", ev)
	}
	if strings.Contains(readLogs(t, logs), "lodash") {
		t.Fatal("a failure line names the package")
	}

	// Both help and invalid flags finalize with their actual exit codes.
	before := len(evs)
	check([]string{"--cache-dir", root, "-h"}, nil, &out, &errOut)
	check([]string{"--cache-dir", root, "--nope"}, nil, &out, &errOut)
	if n := len(logLines(t, logs)); n != before+2 {
		t.Fatalf("help wrote %d lines", n-before)
	}

	var sum bytes.Buffer
	if code := stats([]string{"--cache-dir", root, "--json"}, &sum, &errOut); code != 0 {
		t.Fatal(errOut.String())
	}
	var s Summary
	if err := json.Unmarshal(sum.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Process) != 1 || s.Process[0].Failed != 4 || s.Checks[0].SyncFailed != 0 {
		t.Fatalf("stats %+v", s)
	}
}

// FASTVULN_NO_EVENTS=1 writes nothing, not even the directory.
func TestLogOff(t *testing.T) {
	logs := logEnv(t)
	t.Setenv("FASTVULN_NO_EVENTS", "1")
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	var out, errOut bytes.Buffer
	check([]string{"--cache-dir", root, "npm", "lodash", "4.17.20"}, nil, &out, &errOut)
	if _, err := os.Stat(logs); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("logs dir exists: %v", err)
	}
}

// FASTVULN_TIMINGS=1 prints the phase tree; stats has a table per phase;
// trace prints the last lines' trees.
func TestTimingsStatsTrace(t *testing.T) {
	logEnv(t)
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	t.Setenv("FASTVULN_TIMINGS", "1")
	var out, errOut bytes.Buffer
	timings, err := os.CreateTemp(t.TempDir(), "timings")
	if err != nil {
		t.Fatal(err)
	}
	defer timings.Close()
	code := check([]string{"--cache-dir", root, "npm", "lodash", "4.17.21"}, nil, &out, timings)
	output, err := os.ReadFile(timings.Name())
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 || !bytes.Contains(output, []byte("\n    check.lookup")) || !bytes.Contains(output, []byte("queries=1")) {
		t.Fatalf("exit %d, timings:\n%s", code, output)
	}
	t.Setenv("FASTVULN_TIMINGS", "")
	if code := check([]string{"--cache-dir", root, "--json", "npm", "lodash", "4.17.20"}, nil, &out, &errOut); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(root, "logs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a log under the cache root")
	}

	out.Reset()
	if code := stats([]string{"--cache-dir", root, "--json"}, &out, &errOut); code != 0 {
		t.Fatal(errOut.String())
	}
	var s Summary
	if err := json.Unmarshal(out.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	var lookup *PhaseStats
	for i, p := range s.Phases {
		if p.Name == string(events.SpanCheckLookup) {
			lookup = &s.Phases[i]
		}
	}
	if lookup == nil || lookup.Kind != "check" || lookup.Count != 2 || lookup.Depth != 1 || lookup.Share <= 0 || lookup.Share > 1 {
		t.Fatalf("phases %+v", s.Phases)
	}
	if len(s.Process) != 1 || s.Process[0].Count != 2 || s.Process[0].Wall.P50 == 0 {
		t.Fatalf("process %+v", s.Process)
	}
	out.Reset()
	stats([]string{"--cache-dir", root}, &out, &errOut)
	if !strings.Contains(out.String(), "phases of check") || !strings.Contains(out.String(), "    db.open") {
		t.Fatalf("stats text:\n%s", out.String())
	}

	out.Reset()
	if code := trace([]string{"--cache-dir", root, "--last", "5", "--kind", "check", "--json"}, &out, &errOut); code != 0 {
		t.Fatal(errOut.String())
	}
	var evs []events.Event
	if err := json.Unmarshal(out.Bytes(), &evs); err != nil || len(evs) != 2 || evs[1].Exit == nil || *evs[1].Exit != 1 {
		t.Fatalf("trace --json: %v %s", err, out.String())
	}
	out.Reset()
	if code := trace([]string{"--cache-dir", root}, &out, &errOut); code != 0 || strings.Count(out.String(), "report.render") != 1 || !strings.Contains(out.String(), "json=true") {
		t.Fatalf("trace:\n%s", out.String())
	}
	out.Reset()
	if code := trace([]string{"--cache-dir", root, "--kind", "sync", "--json"}, &out, &errOut); code != 0 || strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("trace of no syncs: %s", out.String())
	}
	if code := trace([]string{"--cache-dir", root, "x"}, &out, &errOut); code != fastvuln.ExitNoAnswer {
		t.Fatal("trace took an argument")
	}
}

// A check --sync is one line: the sync is its refresh phase, its failure
// the line's error code.
func TestLogInlineSync(t *testing.T) {
	logs := logEnv(t)
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	var out, errOut bytes.Buffer
	args := []string{"--cache-dir", root, "--sync", "--sync-timeout", "5s", "--oci", "127.0.0.1:1/none/bundle:current", "npm", "lodash", "4.17.21"}
	if code := check(args, nil, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	evs := logLines(t, logs)
	if len(evs) != 1 || evs[0].ErrorCode != events.ErrNetwork || evs[0].Database != "fresh" || evs[0].Spans[2].Name != events.SpanRefresh {
		t.Fatalf("lines %+v", evs)
	}
	if evs[0].SyncUs <= 0 {
		t.Fatalf("the local line keeps the sync time: %+v", evs[0])
	}
	out.Reset()
	if code := status([]string{"--cache-dir", root}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "last sync") {
		t.Fatalf("status:\n%s", out.String())
	}

	// stats counts the inline sync as a sync, once.
	out.Reset()
	if code := stats([]string{"--cache-dir", root, "--json"}, &out, &errOut); code != 0 {
		t.Fatal(errOut.String())
	}
	var s Summary
	if err := json.Unmarshal(out.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Syncs) != 1 || s.Syncs[0].Count != 1 || s.Syncs[0].Outcomes["failed"] != 1 || s.Checks[0].SyncFailed != 1 || s.FormatVersion != events.Version {
		t.Fatalf("stats %+v", s)
	}

	// What leaves the log for a person or a bug report carries the code,
	// not the text.
	for _, args := range [][]string{{"stats", "--events"}, {"trace", "--json"}, {"status", "--json"}} {
		out.Reset()
		cmd := map[string]func([]string, io.Writer, io.Writer) int{"stats": stats, "trace": trace, "status": status}[args[0]]
		cmd(append([]string{"--cache-dir", root}, args[1:]...), &out, &errOut)
		if strings.Contains(out.String(), `"error":`) || strings.Contains(out.String(), "127.0.0.1") || !strings.Contains(out.String(), "network") {
			t.Fatalf("%v:\n%s", args, out.String())
		}
	}
	out.Reset()
	trace([]string{"--cache-dir", root}, &out, &errOut)
	if strings.Contains(out.String(), "127.0.0.1") || !strings.Contains(out.String(), "error network") {
		t.Fatalf("trace:\n%s", out.String())
	}
}

func TestErrorCode(t *testing.T) {
	cases := []struct {
		err  error
		want events.ErrorCode
	}{
		{fmt.Errorf("localdb: %w: %w", localdb.ErrBusy, context.DeadlineExceeded), events.ErrLock},
		{fmt.Errorf("x: %w", context.DeadlineExceeded), events.ErrTimeout},
		{context.Canceled, events.ErrCanceled},
		{fastvuln.ErrSyncBackoff, events.ErrBackoff},
		{fmt.Errorf("sync: %w", fastvuln.ErrRollback), events.ErrRollback},
		{fmt.Errorf("x: %w", stream.ErrIntegrity), events.ErrChecksum},
		{&net.DNSError{Err: "no such host", Name: "h"}, events.ErrDNS},
		{&oci.StatusError{Code: 503}, events.ErrHTTP5xx},
		{&oci.StatusError{Code: 404}, events.ErrHTTP4xx},
		{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, events.ErrNetwork},
		{&os.PathError{Op: "open", Path: "p", Err: syscall.ENOENT}, events.ErrDisk},
		{errUsage, events.ErrUsage},
		{errors.New("what"), events.ErrOther},
	}
	for _, c := range cases {
		if got := errorCode(c.err); got != c.want {
			t.Errorf("%v: %s, want %s", c.err, got, c.want)
		}
	}
}
