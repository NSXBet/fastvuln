package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// processStart is as close to the process's start as Go code gets: package
// initialisation, before main.
var processStart = time.Now()

const (
	// Give the record time to reach storage under CPU contention. The
	// command still does not wait indefinitely on a slow filesystem.
	metricsStorageWait = 100 * time.Millisecond
	// Optional stderr output must not wait as long as the log append.
	writeWait = 10 * time.Millisecond
)

const childTraceEnv = "FASTVULN_TRACEPARENT"

// Generic trace context is not from fastvuln. A fastvuln parent may pass
// its trace only to another fastvuln process, never to an external tool.
var processTrace = sync.OnceValue(func() events.Trace {
	return events.NewTrace(os.Getenv(childTraceEnv))
})

func eventsOff() bool { return os.Getenv("FASTVULN_NO_EVENTS") == "1" }

func packageManagerEnv() []string {
	env := os.Environ()
	if eventsOff() {
		return env
	}
	out := env[:0]
	for _, e := range env {
		key, _, _ := strings.Cut(e, "=")
		if !strings.EqualFold(key, childTraceEnv) {
			out = append(out, e)
		}
	}
	return out
}

// logDir is the metrics log's directory, as DB.LogDir would say: the
// user's state directory, whatever the cache; "" when there is none.
func logDir() string {
	if eventsOff() {
		return ""
	}
	d, _ := events.Dir()
	return d
}

func logTrigger(trigger string) string {
	switch trigger {
	case "cli", "ci", "timer", "install:bun", "install:pnpm", "install:poetry", "install:npm", "install:npx", "install:pip", "install:uv", "install:uvx":
		return trigger
	default:
		return "other"
	}
}

// cmdLog is a command's metrics, written once after the answer is out.
type cmdLog struct {
	ev     events.Event
	rec    *events.Recorder // nil when the log is off
	t0     time.Time
	busy   time.Duration // for check --serve, time spent answering
	stderr io.Writer
	done   bool
}

func startCommand(kind, trigger string, stderr io.Writer) *cmdLog {
	l := &cmdLog{t0: time.Now(), stderr: stderr}
	if trigger == "" {
		trigger = "cli"
	}
	l.ev = events.Event{Kind: kind, At: l.t0.UTC(), Trigger: trigger}
	if !eventsOff() {
		l.rec = events.NewRecorder(l.t0)
	}
	return l
}

// fail records only the class of a failure, not its text.
func (l *cmdLog) fail(err error) int {
	l.ev.ErrorCode = errorCode(err)
	return fastvuln.ExitNoAnswer
}

func (l *cmdLog) usage() int { return l.fail(errUsage) }

var errUsage = errors.New("usage")

func (l *cmdLog) answered(rep *fastvuln.Report, syncErr error) {
	if l.rec == nil {
		return
	}
	attempted, outcome, sources := l.ev.SyncAttempt, l.ev.Outcome, l.ev.Sources
	l.ev = checkEvent(l.ev.Trigger, l.t0, rep)
	l.ev.SyncAttempt, l.ev.Outcome, l.ev.Sources = attempted, outcome, sources
	if syncErr != nil {
		l.ev.ErrorCode = errorCode(syncErr)
	}
	if rep.PrimaryError != nil {
		// An optional feed can answer even after the primary failed to open.
		// Count the OSV failure without logging the diagnostic text.
		l.ev.Database = ""
		l.ev.ErrorCode = errorCode(rep.PrimaryError)
	}
}

// finish is deferred directly so a panic can be recorded best effort and
// then re-raised unchanged. An exec handoff calls it before replacing us.
func (l *cmdLog) finish(code *int) {
	if p := recover(); p != nil {
		defer func() { panic(p) }()
		l.ev.ErrorCode = events.ErrOther
		exit := fastvuln.ExitNoAnswer // the Go runtime exits 2 after an unrecovered panic
		code = &exit
	}
	if l.rec == nil || l.done {
		return
	}
	l.done = true
	exit := *code
	l.ev.Exit = &exit
	l.ev.DurationUs = time.Since(l.t0).Microseconds()
	if l.busy > 0 {
		l.ev.DurationUs = l.busy.Microseconds()
	}
	l.ev.Spans, l.ev.DroppedSpans = l.rec.Spans(), l.rec.Dropped()
	for _, s := range l.ev.Spans {
		if s.Name == events.SpanRefresh {
			l.ev.SyncUs = s.DurUs // microseconds, where the report has milliseconds
		}
	}
	emit("", &l.ev, l.stderr)
}

// emit prepares an event, then gives storage and optional timings
// independent budgets. It never diagnoses a metrics failure.
func emit(dir string, ev *events.Event, stderr io.Writer) {
	if eventsOff() {
		return
	}
	defer func() { _ = recover() }() // an in-process timings writer may panic
	if dir == "" {
		dir = logDir()
	}
	timings := os.Getenv("FASTVULN_TIMINGS") == "1"
	if dir == "" && !timings {
		return
	}

	prepared := *ev
	t := processTrace()
	prepared.TraceID, prepared.SpanID, prepared.ParentSpanID = t.TraceID, t.SpanID, t.ParentSpanID
	prepared.Trigger = logTrigger(prepared.Trigger)
	prepared.FastvulnVersion, prepared.OS, prepared.Arch = currentVersion(), runtime.GOOS, runtime.GOARCH
	setRusage(&prepared)
	prepared.ProcessUs = time.Since(processStart).Microseconds()
	line, err := events.Marshal(&prepared)
	if err == nil && dir != "" {
		runMetricIO(metricsStorageWait, func(ctx context.Context) []byte {
			_ = events.WriteCurrentLine(ctx, dir, line)
			return nil
		})
	}
	if !timings {
		return
	}
	tree := runMetricIO(writeWait, func(ctx context.Context) []byte {
		var tree bytes.Buffer
		writeTree(&tree, prepared)
		if ctx.Err() != nil {
			return nil
		}
		if f, ok := stderr.(*os.File); ok {
			writeTimings(f, tree.Bytes())
			return nil
		}
		// In-process callers own their writer. They write the tree only if
		// it was ready before the deadline, never from a timed-out worker.
		return tree.Bytes()
	})
	if len(tree) != 0 {
		_, _ = stderr.Write(tree)
	}
}

func runMetricIO(wait time.Duration, work func(context.Context) []byte) []byte {
	type budget struct {
		ctx    context.Context
		cancel context.CancelFunc
	}
	started := make(chan budget, 1)
	done := make(chan []byte, 1)
	go func() {
		defer close(started)
		defer close(done)
		defer func() { _ = recover() }() // telemetry must not change the command's exit
		// Scheduler delays before the worker runs are not stalled I/O.
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		started <- budget{ctx, cancel}
		done <- work(ctx)
	}()
	b, ok := <-started
	if !ok {
		return nil
	}
	defer b.cancel()
	select {
	case tree := <-done:
		if b.ctx.Err() == nil {
			return tree
		}
	case <-b.ctx.Done():
	}
	return nil
}

// terminalText makes strings decoded from a local log safe to print.
func terminalText(s string) string {
	quoted := strconv.QuoteToGraphic(s)
	return quoted[1 : len(quoted)-1]
}

// errorCode handles CLI usage errors and shares the SDK's sync classes.
func errorCode(err error) events.ErrorCode {
	if errors.Is(err, errUsage) {
		return events.ErrUsage
	}
	return fastvuln.SyncErrorCode(err)
}

// writeTree prints a line's phases, indented by nesting, for people. It
// prints the error code, never the error text: the tree may be pasted in a
// bug report, and the text can hold a URL or a path.
func writeTree(w io.Writer, ev events.Event) {
	exit := "-"
	if ev.Exit != nil {
		exit = fmt.Sprint(*ev.Exit)
	}
	fmt.Fprintf(w, "%s %s by %s, exit %s: command %.3f ms, process %.3f ms",
		terminalText(ev.Kind), ev.At.Local().Format("2006-01-02 15:04:05.000"), terminalText(ev.Trigger), exit, ms(ev.DurationUs), ms(ev.ProcessUs))
	if ev.CPUUserUs+ev.CPUSysUs > 0 {
		fmt.Fprintf(w, ", cpu user %.3f ms sys %.3f ms, max rss %d KB", ms(ev.CPUUserUs), ms(ev.CPUSysUs), ev.MaxRSSKB)
	}
	fmt.Fprintln(w)
	if ev.ErrorCode != "" {
		fmt.Fprintf(w, "  error %s\n", terminalText(string(ev.ErrorCode)))
	}
	if ev.DroppedSpans > 0 {
		fmt.Fprintf(w, "  %d phases not recorded (past the cap)\n", ev.DroppedSpans)
	}
	fmt.Fprintf(w, "  trace %s span %s", terminalText(ev.TraceID), terminalText(ev.SpanID))
	if ev.ParentSpanID != "" {
		fmt.Fprintf(w, " parent %s", terminalText(ev.ParentSpanID))
	}
	fmt.Fprintln(w)
	if len(ev.Spans) == 0 {
		return
	}
	depth := make([]int, len(ev.Spans))
	width := 0
	names := make([]string, len(ev.Spans))
	for i, s := range ev.Spans {
		if p := s.Parent; p >= 0 && p < i {
			depth[i] = depth[p] + 1
		}
		names[i] = terminalText(string(s.Name))
		width = max(width, 2*depth[i]+len(names[i]))
	}
	fmt.Fprintf(w, "  %-*s  %9s  %9s\n", width, "phase", "start ms", "ms")
	for i, s := range ev.Spans {
		name := strings.Repeat("  ", depth[i]) + names[i]
		fmt.Fprintf(w, "  %-*s  %9.3f  %9.3f", width, name, ms(s.StartUs), ms(s.DurUs))
		for _, a := range s.Attrs() {
			fmt.Fprintf(w, "  %s", terminalText(a.String()))
		}
		fmt.Fprintln(w)
	}
}
