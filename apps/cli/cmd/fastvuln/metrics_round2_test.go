package main

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

func TestSyncHistoryIgnoresNonAttempts(t *testing.T) {
	logEnv(t)
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"--trigger", "timer", "--min-interval", "0", "--oci", "127.0.0.1:1/none/bundle:current"}, 1},
		{[]string{"--help"}, 0},
		{[]string{"--invalid"}, 2},
		{[]string{"--verify"}, 0},
	} {
		if code := syncCommand(append([]string{"--cache-dir", root}, tc.args...), io.Discard, io.Discard); code != tc.code {
			t.Fatalf("%v exited %d, want %d", tc.args, code, tc.code)
		}
	}
	var out bytes.Buffer
	if code := status([]string{"--cache-dir", root, "--json"}, &out, io.Discard); code != 0 {
		t.Fatalf("status exited %d", code)
	}
	var status statusOut
	if err := json.Unmarshal(out.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if ev := status.LastSync; ev == nil || ev.Trigger != "timer" || ev.ErrorCode != events.ErrNetwork {
		t.Errorf("wrong last sync: %+v", ev)
	}
	out.Reset()
	if code := stats([]string{"--cache-dir", root, "--json"}, &out, io.Discard); code != 0 {
		t.Fatalf("stats exited %d", code)
	}
	var sum Summary
	if err := json.Unmarshal(out.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if len(sum.Syncs) != 1 || sum.Syncs[0].Count != 1 || sum.Syncs[0].Outcomes["failed"] != 1 {
		t.Errorf("non-attempts counted as syncs: %+v", sum.Syncs)
	}
	if len(sum.Process) != 1 || sum.Process[0].Count != 4 {
		t.Errorf("lost invocation metrics: %+v", sum.Process)
	}
}

func TestWrapperPreservesCallerTrace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in for npm")
	}
	for _, setting := range []string{"", "1"} {
		t.Run("opt-out="+setting, func(t *testing.T) {
			const caller = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"
			root := cacheRoot(t, time.Now().Add(-time.Hour))
			p := npmProject(t, root, "4.17.21", "ci")
			p.logs = filepath.Join(t.TempDir(), "logs")
			p.env = append(p.env, "FASTVULN_NO_EVENTS="+setting, "TRACEPARENT="+caller)
			if code, stderr := p.run(t); code != 0 {
				t.Fatalf("wrapper exited %d: %s", code, stderr)
			}
			fastvulnContext := ""
			if setting == "1" {
				fastvulnContext = testParentTrace
			}
			got, err := os.ReadFile(os.Getenv("FAKE_LOG"))
			if suffix := "TRACEPARENT=" + caller + " FASTVULN_TRACEPARENT=" + fastvulnContext + "\n"; err != nil || !strings.HasSuffix(string(got), suffix) {
				t.Errorf("child trace context: %q, %v", got, err)
			}
			if setting == "" {
				ev := logLines(t, p.logs)[0]
				if ev.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
					t.Errorf("adopted caller trace instead of fastvuln context: %+v", ev)
				}
			} else if _, err := os.Stat(p.logs); !os.IsNotExist(err) {
				t.Errorf("opt-out touched metrics: %v", err)
			}
		})
	}
}

type firstWrite struct {
	bytes.Buffer
	do func()
}

func (w *firstWrite) Write(p []byte) (int, error) {
	if f := w.do; f != nil {
		w.do = nil
		f()
	}
	return w.Buffer.Write(p)
}

func (w *firstWrite) WriteString(s string) (int, error) { return w.Write([]byte(s)) }

func TestStatsRawStreamsInFileOrder(t *testing.T) {
	dir := logEnv(t)
	day := time.Now().UTC().Truncate(24 * time.Hour)
	appendAt := func(at time.Time) {
		t.Helper()
		if err := events.Append(dir, events.Event{Kind: events.KindCheck, At: at}); err != nil {
			t.Fatal(err)
		}
	}
	appendAt(day.Add(-time.Hour))
	appendAt(day)
	out := firstWrite{do: func() { appendAt(day.Add(time.Hour)) }}
	if code := stats([]string{"--since", "72h", "--events"}, &out, io.Discard); code != 0 {
		t.Fatalf("stats exited %d", code)
	}
	if got := strings.Count(out.String(), "\n"); got != 3 {
		t.Fatalf("streamed %d lines, want 3: %s", got, out.String())
	}
}

func TestInlineRefreshSetupFailureIsNotSyncAttempt(t *testing.T) {
	dir := logEnv(t)
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	args := []string{"--cache-dir", root, "--sync", "--oci", "invalid", "npm", "lodash", "4.17.21"}
	if code := check(args, nil, io.Discard, io.Discard); code != 0 {
		t.Fatalf("check exited %d", code)
	}
	ev := logLines(t, dir)[0]
	if ev.SyncAttempt || ev.ErrorCode != events.ErrOther || syncOf(ev) != nil {
		t.Fatalf("setup failure counted as a sync: %+v", ev)
	}
}

func TestStatsHistogramKeepsExactMaxWithBoundedBuckets(t *testing.T) {
	var h histogram
	for i := range 100 {
		h.add(int64(i))
	}
	if got := h.percentiles(); got != (Percentiles{P50: 50, P95: 95, Max: 99}) {
		t.Fatalf("small samples: %+v", got)
	}
	for i := range 200_000 {
		h.add(int64(1000 + i))
	}
	h.add(math.MaxInt64)
	got := h.percentiles()
	// Exact values at the full data set's percentile ranks are 100950 and 190995.
	if h.count != 200_101 || len(h.buckets) > 64*64 || got.Max != math.MaxInt64 ||
		got.P50 > 100_950 || float64(got.P50) < 100_950*(1-1.0/64) ||
		got.P95 > 190_995 || float64(got.P95) < 190_995*(1-1.0/64) {
		t.Fatalf("large samples: %+v from %d samples, %d buckets", got, h.count, len(h.buckets))
	}
}

func TestStatsBoundsDimensionsFromEditedLog(t *testing.T) {
	acc := newStatsAccumulator()
	const count = 1000
	for i := range count {
		key := strconv.Itoa(i)
		exit := 10_000 + i
		acc.add(events.Event{
			Kind: events.KindCheck, SyncAttempt: true, Trigger: key, Outcome: key, Exit: &exit,
			Queries: 1, Severities: events.Counts{key: 1}, Spans: []events.Span{{Name: events.Name(key), Parent: -1}},
		})
		acc.add(events.Event{Kind: key})
	}
	sum := acc.summary(time.Hour, 0)
	if len(sum.Syncs) != 1 || len(sum.Process) != 2 || len(sum.Phases) != 1 || len(sum.Checks) != 1 {
		t.Fatalf("unbounded groups: %d syncs, %d kinds, %d phases, %d checks", len(sum.Syncs), len(sum.Process), len(sum.Phases), len(sum.Checks))
	}
	if sum.Syncs[0].Outcomes["other"] != count || sum.Checks[0].Exit[256] != count ||
		sum.Checks[0].Severities["other"] != count || sum.Phases[0].Count != count || sum.Checks[0].Queries != count {
		t.Fatalf("lost aggregate counts: %+v", sum)
	}
}

// Spans recorded by `fastvuln sync --from osv --ecosystems Go,PyPI`.
func TestStatsAttributesSyncTimeToPhases(t *testing.T) {
	const line = `{"kind":"sync","duration_us":6582416,"spans":[
{"name":"flags","start_us":2,"dur_us":4,"parent":-1},
{"name":"db.locate","start_us":8,"dur_us":3,"parent":-1},
{"name":"sync.source","start_us":12,"dur_us":6582383,"parent":-1},
{"name":"sync.build","start_us":12,"dur_us":6488339,"parent":2},
{"name":"build.download","start_us":111,"dur_us":1708637,"parent":3},
{"name":"build.read","start_us":1708799,"dur_us":296126,"parent":3},
{"name":"build.fst","start_us":2004925,"dur_us":12847,"parent":3},
{"name":"build.download","start_us":2017874,"dur_us":2306616,"parent":3},
{"name":"build.read","start_us":4324615,"dur_us":1109891,"parent":3},
{"name":"build.fst","start_us":5434507,"dur_us":1044896,"parent":3},
{"name":"build.pack","start_us":6479453,"dur_us":8898,"parent":3},
{"name":"sync.verify","start_us":6493715,"dur_us":72840,"parent":2},
{"name":"sync.install","start_us":6566555,"dur_us":15047,"parent":2}]}`
	var ev events.Event
	if err := json.Unmarshal([]byte(line), &ev); err != nil {
		t.Fatal(err)
	}
	acc := newStatsAccumulator()
	acc.add(ev)
	sum := acc.summary(time.Hour, 0)
	got := map[string]PhaseStats{}
	for _, p := range sum.Phases {
		got[p.Name] = p
	}
	if _, ok := got["other"]; ok || len(got) != 10 {
		t.Fatalf("phases %+v", sum.Phases)
	}
	if s := got["sync.source"]; s.Depth != 0 || s.Share > 1 || s.Share < 0.99 {
		t.Fatalf("sync.source %+v", s)
	}
	if b := got["sync.build"]; b.Depth != 1 || b.Share > got["sync.source"].Share {
		t.Fatalf("sync.build %+v", b)
	}
	if d := got["build.download"]; d.Depth != 2 || d.Count != 2 || math.Abs(d.Share-0.6100) > 0.001 {
		t.Fatalf("build.download %+v", d)
	}
}
