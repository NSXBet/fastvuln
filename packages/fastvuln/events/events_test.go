package events_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

func TestAppendRead(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	t0 := time.Date(2026, 12, 1, 22, 0, 0, 0, time.UTC)
	for i := range 3 {
		if err := events.Append(dir, events.Event{Kind: events.KindSync, At: t0.Add(time.Duration(i) * time.Hour), Trigger: "timer", Outcome: "unchanged"}); err != nil {
			t.Fatal(err)
		}
	}
	// The UTC date names the file: 22:00 and 23:00 on the 1st, 00:00 on the 2nd.
	for _, name := range []string{"events-2026-12-01.jsonl", "events-2026-12-02.jsonl"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v, want 0600", name, fi.Mode().Perm())
		}
	}
	if fi, err := os.Stat(dir); runtime.GOOS != "windows" && (err != nil || fi.Mode().Perm() != 0o700) {
		t.Fatalf("log dir mode %v %v, want 0700", fi.Mode().Perm(), err)
	}

	// A torn line, and a line of another format version, are skipped and
	// counted, not fatal.
	f, _ := os.OpenFile(filepath.Join(dir, "events-2026-12-01.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("{\"v\":1,\"kind\":\"check\"}\n{\"v\":2,\"kind\n")
	_ = f.Close()

	evs, bad, err := events.Read(dir, t0.Add(time.Hour))
	if err != nil || bad != 2 || len(evs) != 2 || evs[0].V != events.Version || !evs[1].At.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("read: %d events, %d bad, %v", len(evs), bad, err)
	}
	// A window starting on the 2nd does not open the 1st's file.
	if evs, bad, err := events.Read(dir, t0.Add(2*time.Hour)); err != nil || bad != 0 || len(evs) != 1 {
		t.Fatalf("read from the 2nd: %d events, %d bad, %v", len(evs), bad, err)
	}

	last, _, err := events.Last(dir, 2, func(ev events.Event) bool { return ev.Kind == events.KindSync })
	if err != nil || len(last) != 2 || !last[0].At.Equal(t0.Add(time.Hour)) || !last[1].At.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("last 2: %+v %v", last, err)
	}
	if last, _, _ := events.Last(dir, 5, nil); len(last) != 3 {
		t.Fatalf("last 5: %d events", len(last))
	}
	if evs, _, err := events.Read(filepath.Join(dir, "none"), time.Time{}); err != nil || len(evs) != 0 {
		t.Fatalf("missing dir: %v %v", evs, err)
	}
}

func TestFileName(t *testing.T) {
	sp := time.FixedZone("BRT", -3*3600)
	if got := events.FileName(time.Date(2026, 12, 31, 22, 30, 0, 0, sp)); got != "events-2027-01-01.jsonl" {
		t.Fatalf("file name %s, want the UTC date", got)
	}
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	for _, name := range []string{"events-2026-11-30.jsonl", "events-2026-12-01.jsonl", "events-2026-12-31.jsonl", "events.jsonl", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := events.Prune(dir, now, 30*24*time.Hour, events.MaxLogBytes); err != nil {
		t.Fatal(err)
	}
	// The 30th of November ended 30 days and 10 hours ago; the 1st of
	// December ended 29 days and 10 hours ago. Other files are not ours.
	if left := ls(dir); left != "events-2026-12-01.jsonl events-2026-12-31.jsonl events.jsonl notes.txt" {
		t.Fatalf("left %v", left)
	}
	if err := events.Prune(filepath.Join(dir, "none"), now, time.Hour, 1); err != nil {
		t.Fatalf("missing dir: %v", err)
	}

	// Past the size cap the oldest files go first, young or not; today's
	// and yesterday's stay even over the cap, and so does a file from
	// tomorrow.
	dir = t.TempDir()
	for name, size := range map[string]int{"events-2026-12-28.jsonl": 100, "events-2026-12-29.jsonl": 100, "events-2026-12-30.jsonl": 100, "events-2026-12-31.jsonl": 150, "events-2027-01-01.jsonl": 10} {
		if err := os.WriteFile(filepath.Join(dir, name), make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := events.Prune(dir, now, 30*24*time.Hour, 300); err != nil {
		t.Fatal(err)
	}
	if left := ls(dir); left != "events-2026-12-30.jsonl events-2026-12-31.jsonl events-2027-01-01.jsonl" {
		t.Fatalf("size cap left %v", left)
	}
	if err := events.Prune(dir, now, 30*24*time.Hour, 1); err != nil {
		t.Fatal(err)
	}
	if left := ls(dir); left != "events-2026-12-30.jsonl events-2026-12-31.jsonl events-2027-01-01.jsonl" {
		t.Fatalf("today or yesterday went: left %v", left)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "events-2026-12-31.jsonl")); fi.Size() != 150 {
		t.Fatal("today's file was truncated")
	}

	t.Setenv("FASTVULN_LOG_DAYS", "7")
	if events.Retention() != 7*24*time.Hour {
		t.Fatalf("retention %v", events.Retention())
	}
	t.Setenv("FASTVULN_LOG_DAYS", "x")
	if events.Retention() != events.DefaultRetention {
		t.Fatalf("bad FASTVULN_LOG_DAYS: retention %v", events.Retention())
	}
}

func ls(dir string) string {
	ents, _ := os.ReadDir(dir)
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return strings.Join(names, " ")
}

// Goroutines record side by side, each span under its own parent; run
// under -race.
func TestRecorderConcurrent(t *testing.T) {
	r := events.NewRecorder(time.Now())
	root := r.Start(events.SpanCheck)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				sp := r.StartIn(root, events.SpanCheckLookup)
				r.Set(sp, events.Int(events.AttrQueries, 1))
				_ = r.Dur(sp)
				r.End(sp)
				_ = r.Spans()
			}
		}()
	}
	wg.Wait()
	r.End(root)
	spans := r.Spans()
	if len(spans) != events.MaxSpans || r.Dropped() != 8*20+1-events.MaxSpans {
		t.Fatalf("%d spans, %d dropped", len(spans), r.Dropped())
	}
	for _, s := range spans[1:] {
		if s.Parent != 0 || len(s.Attrs()) != 1 {
			t.Fatalf("span %+v", s)
		}
	}
	// StartIn does not move the nesting of Start.
	r = events.NewRecorder(time.Now())
	outer := r.Start(events.SpanCheck)
	side := r.StartIn(-1, events.SpanCheckLookup)
	inner := r.Start(events.SpanDBOpen)
	r.End(side)
	r.End(inner)
	after := r.Start(events.SpanDBClose)
	if s := r.Spans(); s[inner].Parent != int(outer) || s[after].Parent != int(outer) || s[side].Parent != -1 {
		t.Fatalf("nesting %+v", s)
	}
}

// Past MaxSpans a span is counted, not recorded; past MaxLineBytes the
// spans go, then an oversized line is refused.
func TestCaps(t *testing.T) {
	r := events.NewRecorder(time.Now())
	for range events.MaxSpans + 5 {
		r.End(r.Start(events.SpanCheckLookup))
	}
	if len(r.Spans()) != events.MaxSpans || r.Dropped() != 5 {
		t.Fatalf("%d spans, %d dropped", len(r.Spans()), r.Dropped())
	}

	ev := events.Event{Kind: events.KindCheck, Spans: r.Spans(), DroppedSpans: r.Dropped()}
	line, _ := events.Marshal(&ev)
	if len(line) >= events.MaxLineBytes || len(ev.Spans) != events.MaxSpans {
		t.Fatalf("a full recorder does not fit: %d bytes", len(line))
	}
	ev.Severities = events.Counts{strings.Repeat("x", events.MaxLineBytes+1): 1}
	if _, err := events.Marshal(&ev); err == nil || ev.Spans != nil || ev.DroppedSpans != events.MaxSpans+5 || !ev.Truncated {
		t.Fatalf("capped event: %d spans, %d dropped, truncated %v, err %v", len(ev.Spans), ev.DroppedSpans, ev.Truncated, err)
	}
}

// Every method of a nil recorder is a no-op, so instrumented code runs
// without one.
func TestNilRecorder(t *testing.T) {
	var r *events.Recorder
	ref := r.Start(events.SpanCheck)
	r.Set(ref, events.Int(events.AttrQueries, 1))
	r.End(ref)
	if r.Spans() != nil || r.Dur(ref) != 0 {
		t.Fatal("nil recorder recorded")
	}
	if events.FromContext(context.Background()) != nil {
		t.Fatal("empty context has a recorder")
	}
	// The SDK's way in: a context without a recorder.
	rec := events.FromContext(context.Background())
	rec.End(rec.Start(events.SpanDBOpen))
}

// Spans nest by what is open, and survive the JSON line with their tree,
// attributes and order.
func TestSpanTreeRoundTrip(t *testing.T) {
	t0 := time.Now()
	r := events.NewRecorder(t0)
	ctx := events.WithRecorder(context.Background(), r)
	if events.FromContext(ctx) != r {
		t.Fatal("context lost the recorder")
	}
	flags := r.Start(events.SpanFlags)
	r.End(flags)
	check := r.Start(events.SpanCheck)
	open := r.Start(events.SpanDBOpen)
	r.Set(open, events.Int(events.AttrEcosystems, 2))
	time.Sleep(time.Millisecond)
	r.End(open)
	lookup := r.Start(events.SpanCheckLookup)
	r.Set(lookup, events.Int(events.AttrQueries, 3), events.Bool(events.AttrJSON, true), events.Enum(events.AttrStatus, events.ValueStale))
	r.End(lookup)
	r.End(check)
	render := r.Start(events.SpanReportRender)
	r.End(render)

	line, err := events.Marshal(&events.Event{Kind: events.KindCheck, At: t0, Spans: r.Spans()})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(line), `"attrs":{"queries":3,"json":true,"status":"stale"}`) {
		t.Fatalf("line %s", line)
	}
	var ev events.Event
	if err := json.Unmarshal(line, &ev); err != nil {
		t.Fatal(err)
	}
	type node struct {
		name   events.Name
		parent int
	}
	want := []node{{events.SpanFlags, -1}, {events.SpanCheck, -1}, {events.SpanDBOpen, 1}, {events.SpanCheckLookup, 1}, {events.SpanReportRender, -1}}
	if len(ev.Spans) != len(want) {
		t.Fatalf("%d spans", len(ev.Spans))
	}
	for i, w := range want {
		if s := ev.Spans[i]; s.Name != w.name || s.Parent != w.parent {
			t.Fatalf("span %d: %s parent %d, want %s parent %d", i, s.Name, s.Parent, w.name, w.parent)
		}
	}
	o, c := ev.Spans[2], ev.Spans[1]
	if o.DurUs < 1000 || c.DurUs < o.DurUs || o.StartUs < c.StartUs || o.StartUs+o.DurUs > c.StartUs+c.DurUs {
		t.Fatalf("times: check %+v, db.open %+v", c, o)
	}
	attrs := ev.Spans[3].Attrs()
	if len(attrs) != 3 || attrs[0].Any() != int64(3) || attrs[1].Any() != true || attrs[2].Any() != events.ValueStale {
		t.Fatalf("attrs %v", attrs)
	}
	again, _ := events.Marshal(&ev)
	if string(again) != string(line) {
		t.Fatalf("not stable:\n%s\n%s", line, again)
	}
}

// A span costs no allocation once the slice is made: two clock reads and
// an append.
func TestSpanAllocs(t *testing.T) {
	r := events.NewRecorder(time.Now())
	allocs := testing.AllocsPerRun(30, func() {
		ref := r.Start(events.SpanCheckLookup)
		r.Set(ref, events.Int(events.AttrQueries, 1), events.Enum(events.AttrStatus, events.ValueFresh))
		r.End(ref)
	})
	if allocs != 0 {
		t.Fatalf("%v allocations per span", allocs)
	}
}

func TestValueOf(t *testing.T) {
	if v, ok := events.ValueOf("fresh"); !ok || v != events.ValueFresh {
		t.Fatal("fresh")
	}
	if _, ok := events.ValueOf("lodash"); ok {
		t.Fatal("a free string became a value")
	}
}

func TestTraceparent(t *testing.T) {
	const tid, pid = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	ok := []string{
		"00-" + tid + "-" + pid + "-01",
		" 00-" + tid + "-" + pid + "-00\n",
		"01-" + tid + "-" + pid + "-01-future", // a later version may add fields
	}
	for _, s := range ok {
		id, parent, _, good := events.ParseTraceparent(s)
		if !good || id != tid || parent != pid {
			t.Errorf("%q refused", s)
		}
	}
	bad := []string{
		"",
		"garbage",
		"ff-" + tid + "-" + pid + "-01",   // version ff
		"00-" + tid + "-" + pid + "-01-x", // version 00 with more
		"01-" + tid + "-" + pid + "-01x",  // no dash before more
		"00-" + strings.ToUpper(tid) + "-" + pid + "-01",     // uppercase
		"00-00000000000000000000000000000000-" + pid + "-01", // zero trace
		"00-" + tid + "-0000000000000000-01",                 // zero parent
		"00-" + tid[:31] + "g-" + pid + "-01",                // not hex
		"00-" + tid + "-" + pid + "-0",                       // short
		"00_" + tid + "-" + pid + "-01",                      // separator
	}
	for _, s := range bad {
		if _, _, _, good := events.ParseTraceparent(s); good {
			t.Errorf("%q accepted", s)
		}
	}

	child := events.NewTrace(ok[0])
	if child.TraceID != tid || child.ParentSpanID != pid || len(child.SpanID) != 16 || child.SpanID == pid {
		t.Fatalf("child %+v", child)
	}
	root := events.NewTrace("00-bad")
	if len(root.TraceID) != 32 || root.ParentSpanID != "" || root.TraceID == tid {
		t.Fatalf("root %+v", root)
	}
	if id, parent, _, good := events.ParseTraceparent(root.Traceparent()); !good || id != root.TraceID || parent != root.SpanID {
		t.Fatalf("own traceparent %q does not parse", root.Traceparent())
	}
}

// The hand-written encoder writes what encoding/json would, byte for byte,
// for every field and the awkward strings.
func TestMarshalMatchesEncodingJSON(t *testing.T) {
	exit, age := 1, int64(42)
	odd := "<a&b> \"q\" \\ \n\r\t\x01 \u00e9 \u2028 \u2029 \xff \u2026"
	for i := range 32 {
		odd += string(rune(i))
	}
	odd += "\x7f\xc0\x80\xed\xa0\x80\xf0\x9f"
	r := events.NewRecorder(time.Now())
	sp := r.Start(events.SpanCheck)
	r.Set(sp, events.Int(events.AttrQueries, -3), events.Bool(events.AttrJSON, false))
	r.End(sp)
	full := events.Event{
		Kind: odd, At: time.Date(2026, 12, 9, 3, 45, 11, 331548135, time.UTC), Trigger: odd, DurationUs: 228,
		TraceID: "t", SpanID: "s", ParentSpanID: "p", ProcessUs: 1, CPUUserUs: 2, CPUSysUs: 3, MaxRSSKB: 4,
		FastvulnVersion: "v", OS: "o", Arch: "a", SyncAttempt: true, Outcome: "x", ErrorCode: events.ErrDisk, Bytes: 5, Files: 12, Reused: 13,
		Sources: []events.SourceSync{
			{Name: "aikido", Outcome: "installed", Bytes: 22, Files: 2, Reused: 1},
			{Name: odd, Outcome: "failed", ErrorCode: events.ErrNetwork},
		},
		Queries: 6, Vulnerable: 7, Malware: 8, Unknown: 9, Exit: &exit, Database: "fresh", AgeSeconds: &age, SyncUs: 10,
		Severities: events.Counts{"low": 1, "critical": 2, "high": 0}, Skipped: 11,
		Spans: r.Spans(), DroppedSpans: 2, Truncated: true,
	}
	zero := 0
	for _, ev := range []events.Event{full, {}, {Exit: &zero, At: time.Date(2026, 1, 1, 0, 0, 0, 0, time.FixedZone("x", 3600))}} {
		got, err := events.Marshal(&ev)
		if err != nil {
			t.Fatal(err)
		}
		want, err := json.Marshal(&ev)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want)+"\n" {
			t.Errorf("hand-written:\n%s\nencoding/json:\n%s", got, want)
		}
	}
}

func TestStage14RecorderRejectsPrivateAttributes(t *testing.T) {
	r := events.NewRecorder(time.Now())
	r.End(r.Start(events.Name("private-phase")))
	sp := r.Start(events.SpanCheck)
	r.Set(sp, events.Int("private-key", 1),
		events.Enum(events.AttrStatus, "private-value"),
		events.Int(events.AttrStatus, 200),
		events.Bool(events.AttrQueries, false),
		events.Enum(events.AttrStatus, events.ValueFresh),
		events.Int(events.AttrQueries, 2))
	r.End(sp)
	spans := r.Spans()
	if len(spans) != 1 || spans[0].Name != events.SpanCheck {
		t.Fatalf("unexpected phases: %+v", spans)
	}
	attrs := spans[0].Attrs()
	if len(attrs) != 2 || attrs[0].Any() != events.ValueFresh || attrs[1].Any() != int64(2) {
		t.Fatalf("recorder did not enforce the key and value allowlist: %+v", attrs)
	}
}
