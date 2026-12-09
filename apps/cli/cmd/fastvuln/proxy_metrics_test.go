package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

func TestStage14ProxyPhases(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	logs := t.TempDir()
	t.Setenv("FASTVULN_LOG_DIR", logs)
	t.Setenv("FASTVULN_NO_EVENTS", "")
	const allow = "/lodash/-/lodash-4.17.21.tgz"
	const denied = "/evil/-/evil-1.0.0.tgz"
	const unclear = "/files/private-package-1.0.0.tgz"
	paths := []string{"/metadata", denied + "?token=private-query", unclear}
	for i := 0; i < 21; i++ {
		paths = append(paths, allow)
	}
	if code, _, stderr := f.npx(paths...); code != fastvuln.ExitNoAnswer {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	evs := logLines(t, logs)
	if len(evs) != 1 {
		t.Fatalf("got %d log lines", len(evs))
	}
	ev := evs[0]
	counts, requests := 0, 0
	verdicts := map[events.Value]int{}
	for i, s := range ev.Spans {
		attrs := map[events.AttrKey]any{}
		for _, a := range s.Attrs() {
			attrs[a.Key] = a.Any()
		}
		switch s.Name {
		case "proxy.requests":
			counts++
			if attrs["requests"] != int64(23) || attrs["allowed"] != int64(21) ||
				attrs["refused"] != int64(1) || attrs["no_answer"] != int64(1) {
				t.Errorf("proxy counts: %v", attrs)
			}
		case "proxy.request":
			requests++
			if s.Parent < 0 || s.Parent >= i || ev.Spans[s.Parent].Name != "proxy.requests" {
				t.Errorf("wrong parent %d for request", s.Parent)
			}
			v, _ := attrs["verdict"].(events.Value)
			verdicts[v]++
			b, bOK := attrs["bytes"].(int64)
			j, jOK := attrs["judge_us"].(int64)
			u, uOK := attrs["upstream_us"].(int64)
			if !bOK || !jOK || !uOK || j < 0 || u < 0 || j+u > s.DurUs {
				t.Errorf("invalid request measurements: %v, duration %d", attrs, s.DurUs)
			}
			if v == "allowed" && (b != int64(len("content of "+allow)) || u == 0) ||
				v != "allowed" && (b != 0 || u != 0) {
				t.Errorf("wrong bytes or upstream time: %v", attrs)
			}
		}
	}
	if counts != 1 || requests != 16 || verdicts["allowed"] != 14 ||
		verdicts["refused"] != 1 || verdicts["no_answer"] != 1 {
		t.Errorf("got %d summaries and %d request details with verdicts %v", counts, requests, verdicts)
	}
	data, err := events.Marshal(&ev)
	if err != nil {
		t.Fatal(err)
	}
	assertStage14Private(t, data, f.url, strings.TrimPrefix(f.url, "https://"), logs, "lodash",
		"evil", "private-package", "private-query", "4.17.21", "1.0.0", "MAL-2026-1")
}

func assertStage14Private(t *testing.T, data []byte, forbidden ...string) {
	t.Helper()
	for _, s := range forbidden {
		if bytes.Contains(data, []byte(s)) {
			t.Errorf("metrics leaked %q: %s", s, data)
		}
	}
}
