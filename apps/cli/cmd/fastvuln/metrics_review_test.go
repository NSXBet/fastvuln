package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/oci"
)

func TestMetricsLogOnlyRecordsClassesAndCounts(t *testing.T) {
	logs := logEnv(t)
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	if code := check([]string{"--cache-dir", root, "--trigger", "secret-trigger", "npm", "lodash", "4.17.20"}, nil, io.Discard, io.Discard); code != 1 {
		t.Fatalf("check exited %d", code)
	}
	ev := syncEvent("cli", time.Now(), nil, &oci.StatusError{Code: 503, Repo: "example.invalid/repo", Message: "secret-body"})
	emit(logs, &ev, io.Discard)
	raw := readLogs(t, logs)
	for _, secret := range []string{"secret-trigger", "\"advisories\"", "\"error\"", "example.invalid", "secret-body", "GHSA-35jh"} {
		if strings.Contains(raw, secret) {
			t.Errorf("found %q in log: %s", secret, raw)
		}
	}
	got := logLines(t, logs)
	if len(got) != 2 || got[0].Trigger != "other" || got[1].ErrorCode != events.ErrHTTP5xx {
		t.Fatalf("got %+v", got)
	}
}

func TestMetricsPruningFromCheck(t *testing.T) {
	logs := logEnv(t)
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	if err := os.Mkdir(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(logs, events.FileName(time.Now().AddDate(0, 0, -90)))
	seed := func() {
		t.Helper()
		if err := os.WriteFile(old, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func() {
		t.Helper()
		if code := check([]string{"--cache-dir", root, "npm", "lodash", "4.17.21"}, nil, io.Discard, io.Discard); code != 0 {
			t.Fatalf("check exited %d", code)
		}
	}
	seed()
	run()
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("check did not prune: %v", err)
	}
	seed()
	run()
	if _, err := os.Stat(old); err != nil {
		t.Errorf("same-day check pruned again: %v", err)
	}
}

func TestMetricsAppendUsesExitDay(t *testing.T) {
	logs := logEnv(t)
	ev := events.Event{At: time.Now().AddDate(0, 0, -90), Kind: events.KindCheck}
	emit(logs, &ev, io.Discard)
	if _, err := os.Stat(filepath.Join(logs, events.FileName(ev.At))); !os.IsNotExist(err) {
		t.Errorf("recreated the start day's log: %v", err)
	}
	if got := logLines(t, logs); len(got) != 1 || !got[0].At.Equal(ev.At) {
		t.Fatalf("lost the event's start time: %+v", got)
	}
}

func TestMetricsReadersEscapeLogStrings(t *testing.T) {
	dir := logEnv(t)
	var ev events.Event
	const hostile = `{"kind":"a\u001b[2J","trigger":"b\u009b1A","error_code":"c\u202e","trace_id":"d\r","spans":[{"name":"e\t","parent":-1,"attrs":{"key":"\u009d"}}]}`
	if err := json.Unmarshal([]byte(hostile), &ev); err != nil {
		t.Fatal(err)
	}
	ev.At = time.Now()
	if err := events.Append(dir, ev); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		run  func([]string, io.Writer, io.Writer) int
		args []string
	}{
		{"trace tree", trace, nil},
		{"trace JSON", trace, []string{"--json"}},
		{"stats text", stats, nil},
		{"stats JSON", stats, []string{"--json"}},
		{"stats JSONL", stats, []string{"--events"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if code := tc.run(tc.args, &out, io.Discard); code != 0 {
				t.Fatalf("exit %d", code)
			}
			for _, unescaped := range []string{"\x1b", "\u009b", "\u009d", "\u202e", "\r", "\t"} {
				if strings.Contains(out.String(), unescaped) {
					t.Errorf("raw %q in %q", unescaped, out.String())
				}
			}
			if len(tc.args) > 0 && !json.Valid(out.Bytes()) {
				t.Fatalf("invalid JSON: %q", out.String())
			}
		})
	}
}
