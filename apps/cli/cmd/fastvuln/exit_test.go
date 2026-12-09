package main

import (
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
	cmd.Env = append(os.Environ(), "FASTVULN_TEST_ARGS="+string(raw), "FASTVULN_NO_EVENTS=", "FASTVULN_LOG_DIR="+p.logs, "FASTVULN_TIMINGS=", "TRACEPARENT=")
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

// Every exit of every command that records writes exactly one line: a
// return through os.Exit, fail's os.Exit, an exec into the real tool, an
// early failure; and the wrapper's TRACEPARENT reaches the tool it execs.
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
		{"sync network failure", func(t *testing.T, root string) proc {
			return proc{args: []string{"sync", "--cache-dir", root, "--min-interval", "0", "--oci", "127.0.0.1:1/none/bundle:current"}}
		}, want{1, "sync", events.ErrNetwork, -1}, false},
		{"sync open failure", func(t *testing.T, root string) proc {
			return proc{args: []string{"sync", "--cache-dir", root, "--name", ".."}}
		}, want{1, "sync", events.ErrOther, 2}, false},
		{"sync usage", func(t *testing.T, root string) proc {
			return proc{args: []string{"sync", "--cache-dir", root, "--from", "nope"}}
		}, want{2, "sync", events.ErrUsage, 2}, false},
		{"wrapper refuses", func(t *testing.T, root string) proc {
			return npmProject(t, root, "4.17.20", "ci")
		}, want{1, "check", "", 1}, true},
		{"wrapper execs", func(t *testing.T, root string) proc {
			return npmProject(t, root, "4.17.21", "ci")
		}, want{0, "check", "", 0}, true},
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
				// The tool the wrapper execed is a child in the line's trace.
				data, _ := os.ReadFile(log)
				if !strings.Contains(string(data), "TRACEPARENT=00-"+ev.TraceID+"-"+ev.SpanID+"-01") {
					t.Fatalf("the tool saw %q; line trace %s span %s", data, ev.TraceID, ev.SpanID)
				}
			}
		})
	}

	// A process started with a TRACEPARENT joins that trace.
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	const parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	p := proc{logs: filepath.Join(t.TempDir(), "logs"), args: []string{"check", "--cache-dir", root, "npm", "lodash", "4.17.21"}, env: []string{"TRACEPARENT=" + parent}}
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

// npmProject is a project pinning lodash at version, and a fake npm that
// logs its arguments and TRACEPARENT, for fastvuln npm <args>.
func npmProject(t *testing.T, root, version string, args ...string) proc {
	t.Helper()
	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	t.Setenv("FAKE_LOG", log)
	script := "#!/bin/sh\necho \"$@ TRACEPARENT=$TRACEPARENT\" >> \"$FAKE_LOG\"\n"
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
			"FASTVULN_CACHE_DIR=" + root, "FASTVULN_SYNC=0", "FASTVULN_HOOK=", "FASTVULN_ALLOW_STALE=", "FASTVULN_FATAL_SEVERITY=", "FASTVULN_MAX_AGE=",
		},
	}
}
