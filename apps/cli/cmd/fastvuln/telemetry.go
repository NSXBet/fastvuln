package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/osvfetch"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/oci"
)

// processStart is as close to the process's start as Go code gets: package
// initialisation, before main.
var processStart = time.Now()

// writeWait bounds how long a slow disk may hold the exit for the metrics
// line. The answer is already out; past this the line is dropped. A write
// takes about 35 us on a local disk, so 10 ms is some 300 times that: it
// drops a line only when the disk is truly stuck (a hung network home, a
// spun-down drive), and never holds an install for longer than a blink.
const writeWait = 10 * time.Millisecond

// processTrace is this process's trace identity, adopting $TRACEPARENT.
var processTrace = sync.OnceValue(func() events.Trace {
	return events.NewTrace(os.Getenv("TRACEPARENT"))
})

func eventsOff() bool { return os.Getenv("FASTVULN_NO_EVENTS") == "1" }

// exportTrace makes this process the parent of every process it starts
// (the real tool behind a wrapper, a hook's check --serve, …): they inherit
// TRACEPARENT and their lines join this one's trace.
func exportTrace() {
	if !eventsOff() {
		_ = os.Setenv("TRACEPARENT", processTrace().Traceparent())
	}
}

// logDirFor is the metrics log's directory for a --cache-dir value, as
// DB.LogDir would say; "" when there is none to find.
func logDirFor(cacheDir string) string {
	root, err := resolveRoot(cacheDir)
	if err != nil {
		return os.Getenv("FASTVULN_LOG_DIR")
	}
	return events.Dir(root)
}

func resolveRoot(cacheDir string) (string, error) {
	if cacheDir != "" {
		return cacheDir, nil
	}
	return localdb.DefaultRoot()
}

// cmdLog is the metrics line of one command: started with the command,
// filled as it goes, written once by finish after the answer is out.
type cmdLog struct {
	ev     events.Event
	rec    *events.Recorder // nil when the log is off
	t0     time.Time
	dir    string        // the log directory; "" writes nothing (help, a flag error)
	busy   time.Duration // when set, DurationUs (check --serve: time not spent waiting)
	paths  []string      // replaced in error text, with home: the cache root, a scanned dir
	stderr io.Writer
}

func startCommand(kind string, stderr io.Writer) *cmdLog {
	l := &cmdLog{t0: time.Now(), stderr: stderr}
	l.ev = events.Event{Kind: kind, At: l.t0.UTC()}
	if !eventsOff() {
		l.rec = events.NewRecorder(l.t0)
	}
	return l
}

// located says where the log goes, once the flags are parsed.
func (l *cmdLog) located(cacheDir, trigger string) {
	l.ev.Trigger = trigger
	l.dir = logDirFor(cacheDir)
	if root, err := resolveRoot(cacheDir); err == nil {
		l.paths = append(l.paths, root)
	}
}

// fail records a command that ended without an answer; the exit is
// ExitNoAnswer, returned. A usage error keeps no text: it may quote input.
func (l *cmdLog) fail(err error) int {
	exit := fastvuln.ExitNoAnswer
	l.ev.Exit = &exit
	l.ev.ErrorCode = errorCode(err)
	if l.ev.ErrorCode != events.ErrUsage {
		l.ev.Error = redact(err.Error(), l.paths...)
	}
	return exit
}

// usage is fail for bad arguments or input.
func (l *cmdLog) usage() int { return l.fail(errUsage) }

var errUsage = errors.New("usage")

// answered records the report of a check or scan.
func (l *cmdLog) answered(rep *fastvuln.Report, syncErr error) {
	ev := checkEvent(l.ev.Trigger, l.t0, rep)
	ev.Spans = nil
	if syncErr != nil {
		ev.ErrorCode = errorCode(syncErr)
		ev.Error = redact(syncErr.Error(), l.paths...)
	}
	l.ev = ev
}

// finish writes the line, if the command got far enough to know where.
func (l *cmdLog) finish() {
	if l.rec == nil || l.dir == "" {
		return
	}
	l.ev.DurationUs = time.Since(l.t0).Microseconds()
	if l.busy > 0 {
		l.ev.DurationUs = l.busy.Microseconds()
	}
	l.ev.Spans, l.ev.DroppedSpans = l.rec.Spans(), l.rec.Dropped()
	for _, s := range l.ev.Spans {
		if s.Name == events.SpanRefresh && l.ev.Database != "" {
			l.ev.SyncUs = s.DurUs // microseconds, where the report has milliseconds
		}
	}
	emit(l.dir, &l.ev, l.stderr)
}

// record writes ev to the database's metrics log, with the process's
// numbers. A failure is reported, never fatal: logging must not change a
// verdict.
func record(db *fastvuln.DB, ev events.Event, stderr io.Writer) {
	emit(db.LogDir(), &ev, stderr)
}

// recordFailure records a command that failed before it had a database to
// ask where its log is: the log of cacheDir ("" for the default root).
func recordFailure(kind, trigger, cacheDir string, err error, stderr io.Writer) {
	if eventsOff() {
		return
	}
	l := &cmdLog{t0: processStart, stderr: stderr, ev: events.Event{Kind: kind, At: processStart.UTC()}}
	l.located(cacheDir, trigger)
	l.fail(err)
	if l.dir != "" {
		l.ev.DurationUs = time.Since(processStart).Microseconds()
		emit(l.dir, &l.ev, stderr)
	}
}

// recordCheckFailure is recordFailure for a check.
func recordCheckFailure(trigger string, err error, stderr io.Writer) {
	recordFailure(events.KindCheck, trigger, "", err, stderr)
}

// emit adds the process's identity and numbers to ev and writes it, in a
// goroutine waited for at most writeWait: one open, one write, one close,
// no fsync.
func emit(dir string, ev *events.Event, stderr io.Writer) {
	if eventsOff() {
		return
	}
	t := processTrace()
	ev.TraceID, ev.SpanID, ev.ParentSpanID = t.TraceID, t.SpanID, t.ParentSpanID
	ev.FastvulnVersion, ev.OS, ev.Arch = version, runtime.GOOS, runtime.GOARCH
	setRusage(ev)
	ev.ProcessUs = time.Since(processStart).Microseconds()
	line, err := events.Marshal(ev)
	if err == nil {
		done := make(chan error, 1)
		go func() { done <- events.WriteLine(dir, ev.At, line) }()
		select {
		case err = <-done:
		case <-time.After(writeWait):
			err = fmt.Errorf("not written within %s", writeWait)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "fastvuln: metrics log: %v\n", err)
	}
	if os.Getenv("FASTVULN_TIMINGS") == "1" {
		writeTree(stderr, *ev)
	}
}

// exported is ev fit to leave the machine's log (stats --events, trace
// --json, status --json): the error code stays, the free text does not.
func exported(ev events.Event) events.Event {
	ev.Error = ""
	return ev
}

// redact replaces paths, then the home directory, in an error's text.
func redact(s string, paths ...string) string {
	for _, p := range paths {
		if p = filepath.Clean(p); len(p) > 1 {
			s = strings.ReplaceAll(s, p, "<dir>")
		}
	}
	return events.ErrorText(s)
}

// errorCode puts err in one of the log's categories, from the errors the
// SDK and the standard library return.
func errorCode(err error) events.ErrorCode {
	var (
		dns    *net.DNSError
		status *oci.StatusError
		netErr net.Error
		opErr  *net.OpError
		pathEr *fs.PathError
	)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errUsage):
		return events.ErrUsage
	case errors.Is(err, localdb.ErrBusy):
		return events.ErrLock
	case errors.Is(err, context.Canceled):
		return events.ErrCanceled
	case errors.Is(err, fastvuln.ErrSyncBackoff):
		return events.ErrBackoff
	case errors.Is(err, fastvuln.ErrRollback), errors.Is(err, stream.ErrRegression):
		return events.ErrRollback
	case errors.Is(err, stream.ErrIntegrity), errors.Is(err, osvfetch.ErrCRCMismatch):
		return events.ErrChecksum
	case errors.As(err, &dns):
		return events.ErrDNS
	case errors.As(err, &status):
		if status.Code >= 500 {
			return events.ErrHTTP5xx
		}
		return events.ErrHTTP4xx
	case errors.Is(err, oci.ErrUnauthorized):
		return events.ErrHTTP4xx
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return events.ErrTimeout
	case errors.As(err, &opErr), errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		return events.ErrNetwork
	case errors.As(err, &pathEr), errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.ENOSPC):
		return events.ErrDisk
	}
	return events.ErrOther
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
		ev.Kind, ev.At.Local().Format("2006-01-02 15:04:05.000"), ev.Trigger, exit, ms(ev.DurationUs), ms(ev.ProcessUs))
	if ev.CPUUserUs+ev.CPUSysUs > 0 {
		fmt.Fprintf(w, ", cpu user %.3f ms sys %.3f ms, max rss %d KB", ms(ev.CPUUserUs), ms(ev.CPUSysUs), ev.MaxRSSKB)
	}
	fmt.Fprintln(w)
	if ev.ErrorCode != "" {
		fmt.Fprintf(w, "  error %s\n", ev.ErrorCode)
	}
	if ev.DroppedSpans > 0 {
		fmt.Fprintf(w, "  %d phases not recorded (past the cap)\n", ev.DroppedSpans)
	}
	fmt.Fprintf(w, "  trace %s span %s", ev.TraceID, ev.SpanID)
	if ev.ParentSpanID != "" {
		fmt.Fprintf(w, " parent %s", ev.ParentSpanID)
	}
	fmt.Fprintln(w)
	if len(ev.Spans) == 0 {
		return
	}
	depth := make([]int, len(ev.Spans))
	width := 0
	for i, s := range ev.Spans {
		if p := s.Parent; p >= 0 && p < i {
			depth[i] = depth[p] + 1
		}
		width = max(width, 2*depth[i]+len(s.Name))
	}
	fmt.Fprintf(w, "  %-*s  %9s  %9s\n", width, "phase", "start ms", "ms")
	for i, s := range ev.Spans {
		name := strings.Repeat("  ", depth[i]) + string(s.Name)
		fmt.Fprintf(w, "  %-*s  %9.3f  %9.3f", width, name, ms(s.StartUs), ms(s.DurUs))
		for _, a := range s.Attrs() {
			fmt.Fprintf(w, "  %s", a)
		}
		fmt.Fprintln(w)
	}
}
