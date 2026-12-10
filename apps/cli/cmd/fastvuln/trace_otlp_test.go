package main

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

func TestStage14TraceOTLP(t *testing.T) {
	const traceID = "0123456789abcdef0123456789abcdef"
	const parentID = "1111111111111111"
	const cmdID = "2222222222222222"
	logs := t.TempDir()
	t.Setenv("FASTVULN_LOG_DIR", logs)
	t.Setenv("FASTVULN_NO_EVENTS", "")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
	at := time.Date(2026, 9, 1, 2, 3, 4, 5000, time.UTC)
	var spans []events.Span
	if err := json.Unmarshal([]byte(`[
		{"name":"sync.source","start_us":3,"dur_us":12,"parent":-1,"attrs":{"source":"osv","private-key":"private-value"}},
		{"name":"private-span","start_us":4,"dur_us":1,"parent":0},
		{"name":"sync.download","start_us":6,"dur_us":7,"parent":0,"attrs":{"bytes":9007199254740993,"files":"secret-file","json":false}},
		{"name":"sync.fetch","start_us":7,"dur_us":4,"parent":1,"attrs":{"status":"204","source":"private-source"}}
	]`), &spans); err != nil {
		t.Fatal(err)
	}
	ev := events.Event{Kind: events.KindSync, At: at, Trigger: "private-trigger", Outcome: "private-outcome",
		ErrorCode: "private-error", FastvulnVersion: "private-version", DurationUs: 20,
		TraceID: traceID, SpanID: cmdID, ParentSpanID: parentID, Spans: spans}
	if err := events.Append(logs, ev); err != nil {
		t.Fatal(err)
	}
	ev.Kind, ev.SpanID, ev.ParentSpanID, ev.Spans = events.KindCheck, "3333333333333333", cmdID, nil
	ev.At = at.Add(time.Second)
	if err := events.Append(logs, ev); err != nil {
		t.Fatal(err)
	}

	var out, stderr bytes.Buffer
	args := []string{"--otlp", "--last", "2"}
	if code := trace(args, &out, &stderr); code != 0 {
		t.Fatalf("trace --otlp exit %d: %s", code, &stderr)
	}
	assertStage14Private(t, out.Bytes(), "private-", "secret-file")
	var doc struct {
		ResourceSpans []struct {
			ScopeSpans []struct {
				Spans []struct {
					Name, TraceID, SpanID, ParentSpanID string
					StartTimeUnixNano, EndTimeUnixNano  string
					Attributes                          []struct {
						Key   string
						Value map[string]any
					}
				}
			}
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.ResourceSpans) != 1 || len(doc.ResourceSpans[0].ScopeSpans) != 1 {
		t.Fatalf("wrong OTLP envelope: %s", &out)
	}
	ss := doc.ResourceSpans[0].ScopeSpans[0].Spans
	if len(ss) != 5 {
		t.Fatalf("want two commands and three phases: %s", &out)
	}
	byName := make(map[string]int)
	for i, s := range ss {
		byName[s.Name] = i
		if s.TraceID != traceID || len(s.SpanID) != 16 {
			t.Errorf("OTLP identity: %+v", s)
		}
	}
	root := ss[byName["fastvuln.sync"]]
	source := ss[byName["sync.source"]]
	download := ss[byName["sync.download"]]
	fetch := ss[byName["sync.fetch"]]
	child := ss[byName["fastvuln.check"]]
	if root.SpanID != cmdID || root.ParentSpanID != parentID || source.ParentSpanID != cmdID ||
		download.ParentSpanID != source.SpanID || fetch.ParentSpanID != source.SpanID || child.ParentSpanID != cmdID {
		t.Errorf("lost parent links: %s", &out)
	}
	if download.StartTimeUnixNano != "1788228184000011000" || download.EndTimeUnixNano != "1788228184000018000" {
		t.Errorf("lost time precision: %+v", download)
	}
	if len(download.Attributes) != 2 || download.Attributes[0].Key != "bytes" ||
		download.Attributes[0].Value["intValue"] != "9007199254740993" ||
		download.Attributes[1].Key != "json" || download.Attributes[1].Value["boolValue"] != false {
		t.Errorf("wrong OTLP attribute types: %+v", download.Attributes)
	}
	var again bytes.Buffer
	if code := trace(args, &again, io.Discard); code != 0 || again.String() != out.String() {
		t.Error("repeat export changed IDs")
	}
	if code := trace([]string{"--otlp", "--json"}, io.Discard, io.Discard); code != fastvuln.ExitNoAnswer {
		t.Errorf("conflicting formats exit %d", code)
	}
}

func TestTraceOTLPLastLimit(t *testing.T) {
	t.Setenv("FASTVULN_LOG_DIR", t.TempDir())
	t.Setenv("FASTVULN_NO_EVENTS", "")

	var out, stderr bytes.Buffer
	code := trace([]string{"--otlp", "--last", "101"}, &out, &stderr)
	if code != fastvuln.ExitNoAnswer || out.Len() != 0 || !bytes.Contains(stderr.Bytes(), []byte("--last must be at most 100")) {
		t.Fatalf("over limit: exit %d, stdout %q, stderr %q", code, &out, &stderr)
	}
	for _, args := range [][]string{{"--otlp", "--last", "100"}, {"--json", "--last", "101"}} {
		out.Reset()
		stderr.Reset()
		if code := trace(args, &out, &stderr); code != fastvuln.ExitClean || !json.Valid(out.Bytes()) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, &out, &stderr)
		}
	}
}
