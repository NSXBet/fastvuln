package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// TestMain doubles as the fastvuln binary: with FASTVULN_TEST_ARGS set, the
// test binary runs main with those arguments, so a test can run a real
// process through every exit (os.Exit, exec, an early failure).
func TestMain(m *testing.M) {
	networkBlocked := guardTestNetwork()
	// With FASTVULN_TEST_TOOL set, the test binary instead stands in for a
	// package manager behind the proxy: it fetches its arguments and exits.
	if os.Getenv("FASTVULN_TEST_TOOL") != "" {
		os.Exit(toolMain(os.Args[1:]))
	}
	if os.Getenv("FASTVULN_TEST_PANIC") == "1" {
		check([]string{"npm", "lodash", "4.17.21"}, nil, panicWriter{}, os.Stderr)
		os.Exit(99)
	}
	if raw := os.Getenv("FASTVULN_TEST_ARGS"); raw != "" {
		var args []string
		if err := json.Unmarshal([]byte(raw), &args); err != nil {
			panic(err)
		}
		os.Args = append([]string{"fastvuln"}, args...)
		main()
		os.Exit(0)
	}
	// The metrics log of every test goes to a directory of the tests'
	// own, never the user's; a test that reads it sets its own (logEnv).
	dir, err := os.MkdirTemp("", "fastvuln-logs-")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("FASTVULN_LOG_DIR", dir)
	code := m.Run()
	if networkBlocked.Load() {
		code = 1
	}
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type proc struct {
	logs  string // FASTVULN_LOG_DIR
	args  []string
	env   []string
	dir   string
	stdin string
}

func (p proc) run(t *testing.T) (code int, stderr string) {
	t.Helper()
	raw, _ := json.Marshal(p.args)
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "FASTVULN_TEST_ARGS="+string(raw), "FASTVULN_NO_EVENTS=", "FASTVULN_LOG_DIR="+p.logs, "FASTVULN_TIMINGS=", "TRACEPARENT=", "FASTVULN_TRACEPARENT=")
	cmd.Env = append(cmd.Env, p.env...)
	cmd.Dir, cmd.Stdin = p.dir, strings.NewReader(p.stdin)
	var errb strings.Builder
	cmd.Stderr = &errb
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		return exit.ExitCode(), errb.String()
	case err != nil:
		t.Fatal(err)
	}
	return 0, errb.String()
}

type panicWriter struct{}

func (panicWriter) Write([]byte) (int, error) { panic("test output panic") }

func TestMetricsPanicExit(t *testing.T) {
	logs := logEnv(t)
	t.Setenv("FASTVULN_CACHE_DIR", cacheRoot(t, time.Now().Add(-time.Hour)))
	code, stderr := (proc{logs: logs, env: []string{"FASTVULN_TEST_PANIC=1"}}).run(t)
	if code != 2 || !strings.Contains(stderr, "test output panic") {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	got := logLines(t, logs)
	if len(got) != 1 || got[0].Exit == nil || *got[0].Exit != 2 || got[0].ErrorCode != events.ErrOther {
		t.Fatalf("panic metrics: %+v", got)
	}
}

func TestMetricsTimingsWithBrokenStderr(t *testing.T) {
	t.Setenv("FASTVULN_SOURCES", defaultSources)
	logs := logEnv(t)
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	raw, _ := json.Marshal([]string{"check", "--cache-dir", root, "npm", "lodash", "4.17.21"})
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "FASTVULN_TEST_ARGS="+string(raw), "FASTVULN_TIMINGS=1")
	var stdout bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, writer
	if err := cmd.Run(); err != nil || stdout.String() != "npm lodash@4.17.21: not vulnerable\n" {
		t.Fatalf("check with broken timings pipe: %v, stdout %q", err, stdout.String())
	}
	if got := logLines(t, logs); len(got) != 1 {
		t.Fatalf("got %d lines", len(got))
	}
}

func TestMetricsOptOutDoesNotPruneOnSync(t *testing.T) {
	logs := t.TempDir()
	old := filepath.Join(logs, events.FileName(time.Now().AddDate(0, 0, -90)))
	if err := os.WriteFile(old, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	p := proc{logs: logs, args: []string{"sync", "--cache-dir", root, "--min-interval", "0", "--oci", "127.0.0.1:1/none/bundle:current"}, env: []string{"FASTVULN_NO_EVENTS=1"}}
	if code, stderr := p.run(t); code != 1 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	entries, err := os.ReadDir(logs)
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(old) {
		t.Fatalf("log directory changed: %v, %v", entries, err)
	}
	if got, err := os.ReadFile(old); string(got) != "keep" || err != nil {
		t.Fatalf("existing log changed: %q, %v", got, err)
	}
}

// Every exit of every command that records writes exactly one line: a
// return through os.Exit, an exec into the real tool, or an early failure.
func TestOneLinePerProcess(t *testing.T) {
	if testing.Short() {
		t.Skip("runs processes")
	}
	scripts := runtime.GOOS != "windows"
	type want struct {
		code  int
		kind  string
		error events.ErrorCode
		exit  int // -1: no exit field
	}
	cases := []struct {
		name   string
		setup  func(t *testing.T, root string) proc
		want   want
		script bool
	}{
		{"check clean", func(t *testing.T, root string) proc {
			return proc{args: []string{"check", "--cache-dir", root, "npm", "lodash", "4.17.21"}}
		}, want{0, "check", "", 0}, false},
		{"check findings", func(t *testing.T, root string) proc {
			return proc{args: []string{"check", "--cache-dir", root, "npm", "lodash", "4.17.20"}}
		}, want{1, "check", "", 1}, false},
		{"check usage", func(t *testing.T, root string) proc {
			return proc{args: []string{"check", "--cache-dir", root, "npm"}}
		}, want{2, "check", events.ErrUsage, 2}, false},
		{"check invalid flag", func(t *testing.T, _ string) proc {
			return proc{args: []string{"check", "--not-a-flag"}}
		}, want{2, "check", events.ErrUsage, 2}, false},
		{"scan help", func(t *testing.T, _ string) proc {
			return proc{args: []string{"scan", "--help"}}
		}, want{0, "check", "", 0}, false},
		{"check early failure", func(t *testing.T, root string) proc {
			bad := t.TempDir()
			if err := os.WriteFile(filepath.Join(bad, fastvuln.DefaultName), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return proc{args: []string{"check", "--cache-dir", bad, "npm", "lodash", "4.17.21"}}
		}, want{2, "check", events.ErrDisk, 2}, false},
		{"check serve", func(t *testing.T, root string) proc {
			return proc{args: []string{"check", "--cache-dir", root, "--serve"}, stdin: `[{"ecosystem":"npm","name":"lodash","version":"4.17.21"}]` + "\n"}
		}, want{0, "check", "", 0}, false},
		{"scan", func(t *testing.T, root string) proc {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lockJSON(map[string]string{"lodash": "4.17.20"})), 0o600); err != nil {
				t.Fatal(err)
			}
			return proc{args: []string{"scan", "--cache-dir", root, dir}}
		}, want{1, "check", "", 1}, false},
		{"sync invalid flag", func(t *testing.T, _ string) proc {
			return proc{args: []string{"sync", "--not-a-flag"}}
		}, want{2, "sync", events.ErrUsage, 2}, false},
		{"sync verify", func(t *testing.T, root string) proc {
			return proc{args: []string{"sync", "--cache-dir", root, "--verify"}}
		}, want{0, "sync", "", 0}, false},
		{"sync verify fails", func(t *testing.T, _ string) proc {
			return proc{args: []string{"sync", "--cache-dir", t.TempDir(), "--verify"}}
		}, want{1, "sync", events.ErrOther, 1}, false},
		{"sync network failure", func(t *testing.T, root string) proc {
			return proc{args: []string{"sync", "--cache-dir", root, "--min-interval", "0", "--oci", "127.0.0.1:1/none/bundle:current"}}
		}, want{1, "sync", events.ErrNetwork, 1}, false},
		{"sync open failure", func(t *testing.T, root string) proc {
			return proc{args: []string{"sync", "--cache-dir", root, "--name", ".."}}
		}, want{1, "sync", events.ErrOther, 1}, false},
		{"sync usage", func(t *testing.T, root string) proc {
			return proc{args: []string{"sync", "--cache-dir", root, "--from", "nope"}}
		}, want{2, "sync", events.ErrUsage, 2}, false},
		{"wrapper refuses", func(t *testing.T, root string) proc {
			return npmProject(t, root, "4.17.20", "ci")
		}, want{1, "check", "", 1}, true},
		{"wrapper execs", func(t *testing.T, root string) proc {
			return npmProject(t, root, "4.17.21", "ci")
		}, want{0, "check", "", 0}, true},
		{"wrapper warns and execs", func(t *testing.T, root string) proc {
			p := npmProject(t, root, "4.17.20", "ci")
			p.env = append(p.env, "FASTVULN_FATAL_SEVERITY=none")
			return p
		}, want{0, "check", "", 0}, true},
		{"wrapper resolution fails", func(t *testing.T, root string) proc {
			p := npmProject(t, root, "4.17.21", "i", "missing")
			p.env = append(p.env, "FAKE_NPM_EXIT=7")
			return p
		}, want{2, "check", events.ErrOther, 2}, true},
		{"wrapper tool missing", func(t *testing.T, _ string) proc {
			return proc{args: []string{"npm", "ci"}, env: []string{"PATH=" + t.TempDir()}}
		}, want{127, "check", events.ErrOther, 127}, false},
		{"wrapper fails early", func(t *testing.T, root string) proc {
			p := npmProject(t, root, "4.17.21", "ci")
			p.env = append(p.env, "FASTVULN_MAX_AGE=soon")
			return p
		}, want{2, "check", events.ErrOther, 2}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.script && !scripts {
				t.Skip("shell script stand-in for npm")
			}
			root := cacheRoot(t, time.Now().Add(-time.Hour))
			p := c.setup(t, root)
			p.logs = filepath.Join(t.TempDir(), "logs")
			code, stderr := p.run(t)
			if code != c.want.code {
				t.Fatalf("exit %d, want %d; stderr:\n%s", code, c.want.code, stderr)
			}
			evs := logLines(t, p.logs)
			if strings.HasPrefix(p.logs, root) {
				t.Fatal("the log is under the cache")
			}
			if len(evs) != 1 {
				t.Fatalf("%d lines, want 1; stderr:\n%s", len(evs), stderr)
			}
			ev := evs[0]
			if ev.Kind != c.want.kind || ev.ErrorCode != c.want.error || ev.ProcessUs <= 0 || ev.TraceID == "" {
				t.Fatalf("line %+v", ev)
			}
			if c.want.exit >= 0 && (ev.Exit == nil || *ev.Exit != c.want.exit) {
				t.Fatalf("line exit %v, want %d", ev.Exit, c.want.exit)
			}
			if log := os.Getenv("FAKE_LOG"); c.want.code == 0 && c.script {
				// The caller's generic context is left alone, not replaced by ours.
				data, err := os.ReadFile(log)
				if err != nil || strings.Count(string(data), "config list ") != 1 ||
					!strings.HasSuffix(string(data), "TRACEPARENT="+testParentTrace+" FASTVULN_TRACEPARENT=\n") {
					t.Fatalf("the tool saw %q: %v", data, err)
				}
			}
		})
	}

	// Generic trace context from the environment is ignored by default.
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	p := proc{logs: filepath.Join(t.TempDir(), "logs"), args: []string{"check", "--cache-dir", root, "npm", "lodash", "4.17.21"}, env: []string{"TRACEPARENT=" + testParentTrace}}
	if code, stderr := p.run(t); code != 0 {
		t.Fatal(stderr)
	}
	if ev := logLines(t, p.logs)[0]; ev.TraceID == "4bf92f3577b34da6a3ce929d0e0e4736" || ev.ParentSpanID != "" {
		t.Errorf("adopted generic trace context: %+v", ev)
	}
	p.logs = filepath.Join(t.TempDir(), "logs")
	p.env = []string{"FASTVULN_TRACEPARENT=" + testParentTrace}
	if code, stderr := p.run(t); code != 0 {
		t.Fatal(stderr)
	}
	if ev := logLines(t, p.logs)[0]; ev.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || ev.ParentSpanID != "00f067aa0ba902b7" || ev.SpanID == "00f067aa0ba902b7" {
		t.Fatalf("line %+v", ev)
	}

	// FASTVULN_NO_EVENTS=1: no line, no directory.
	p.env = []string{"FASTVULN_NO_EVENTS=1"}
	p.logs = filepath.Join(t.TempDir(), "logs")
	if code, _ := p.run(t); code != 0 {
		t.Fatal("exit")
	}
	if _, err := os.Stat(p.logs); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("logs with FASTVULN_NO_EVENTS=1: %v", err)
	}
}

const testParentTrace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

// npmProject is a project pinning lodash at version, and a fake npm that
// logs its arguments and TRACEPARENT, for fastvuln npm <args>.
func npmProject(t *testing.T, root, version string, args ...string) proc {
	t.Helper()
	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	t.Setenv("FAKE_LOG", log)
	script := `#!/bin/sh
echo "$@ TRACEPARENT=$TRACEPARENT FASTVULN_TRACEPARENT=$FASTVULN_TRACEPARENT" >> "$FAKE_LOG"
if [ "$1" = config ] && [ "$2" = list ]; then
  printf '%s\n' 'location = "user"' 'global = false' 'package-lock = true' 'save = true'
  exit 0
fi
if [ "$1" = prefix ]; then
  pwd -P
  exit 0
fi
exit "${FAKE_NPM_EXIT:-0}"
`
	if err := os.WriteFile(filepath.Join(bin, "npm"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lockJSON(map[string]string{"lodash": version})), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Minute) // older than the lockfile: no relock
	if err := os.Chtimes(filepath.Join(dir, "package.json"), past, past); err != nil {
		t.Fatal(err)
	}
	return proc{
		args: append([]string{"npm"}, args...),
		dir:  dir,
		env: []string{
			"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "FAKE_LOG=" + log,
			"FASTVULN_CACHE_DIR=" + root, "FASTVULN_SYNC=0", "TRACEPARENT=" + testParentTrace, "FASTVULN_TRACEPARENT=" + testParentTrace, "FASTVULN_HOOK=", "FASTVULN_ALLOW_STALE=", "FASTVULN_FATAL_SEVERITY=", "FASTVULN_MAX_AGE=",
		},
	}
}
