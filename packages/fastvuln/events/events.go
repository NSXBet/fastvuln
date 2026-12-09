// Package events is fastvuln's local metrics log. It records one JSON line
// per command, with its phases, in a daily file in the user's state directory.
// The log keeps counts and error codes, not package names, advisory IDs, or
// error text. Writing is best effort and must never change a verdict.
package events

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Version is the Event format version. 2 added spans, trace identity,
// whole-process numbers and error codes, and moved the log to daily files.
const Version = 2

// DefaultRetention is how long daily files are kept, when
// $FASTVULN_LOG_DAYS does not say otherwise.
const DefaultRetention = 30 * 24 * time.Hour

// MaxLogBytes caps the log directory: past it Prune deletes the oldest
// daily files, whatever their age, but never today's nor yesterday's.
const MaxLogBytes = 32 << 20

// MaxLineBytes caps one line. Past it Marshal drops the spans (counted in
// DroppedSpans and Truncated), then refuses lines that still do not fit.
const MaxLineBytes = 64 << 10

// Kinds of Event.
const (
	KindSync  = "sync"
	KindCheck = "check"
)

// Event is one line of the log: one command.
type Event struct {
	V    int       `json:"v"`
	Kind string    `json:"kind"`
	At   time.Time `json:"at"` // when the command started
	// Trigger is who ran it: "cli", "timer", "install:bun", "install:npm", …
	Trigger string `json:"trigger"`
	// DurationUs is the command's own time, from its start (At) to its end;
	// ProcessUs is the whole process's, from its start to just before the
	// line is written.
	DurationUs int64 `json:"duration_us"`

	// Trace identity, W3C trace context: a line adopts the trace of a
	// fastvuln parent it was started with, and names that span its parent.
	TraceID      string `json:"trace_id,omitempty"`
	SpanID       string `json:"span_id,omitempty"`
	ParentSpanID string `json:"parent_span_id,omitempty"`

	// The process. CPU and RSS come from getrusage; absent on Windows.
	ProcessUs       int64  `json:"process_us,omitempty"`
	CPUUserUs       int64  `json:"cpu_user_us,omitempty"`
	CPUSysUs        int64  `json:"cpu_sys_us,omitempty"`
	MaxRSSKB        int64  `json:"max_rss_kb,omitempty"`
	FastvulnVersion string `json:"fastvuln_version,omitempty"`
	OS              string `json:"os,omitempty"`
	Arch            string `json:"arch,omitempty"`

	// SyncAttempt distinguishes SDK sync work (including skipped attempts)
	// from invocations that only parse flags, help, or verify local files.
	SyncAttempt bool `json:"sync_attempt,omitempty"`

	// Outcome is a sync's (or a check's inline sync's); empty when it
	// failed. ErrorCode says why a sync failed, or why a command
	// failed before it had an answer (then a check has no Database).
	Outcome   string    `json:"outcome,omitempty"`
	ErrorCode ErrorCode `json:"error_code,omitempty"`
	// Bytes is what the sync downloaded of the bundle: the compressed size
	// of the Files it fetched. Reused counts the files it took from the
	// database it replaced, because they had not changed.
	Bytes  int64 `json:"bytes,omitempty"`
	Files  int   `json:"files,omitempty"`
	Reused int   `json:"reused,omitempty"`
	// Sources are optional syncs done by the same command, not separate lines.
	Sources []SourceSync `json:"sources,omitempty"`

	// Check (and scan). SyncUs is the part of DurationUs spent on the sync in
	// front of it (check --sync), with that sync's outcome in Outcome.
	Queries    int          `json:"queries,omitempty"`
	Vulnerable int          `json:"vulnerable,omitempty"`
	Malware    int          `json:"malware,omitempty"`
	Unknown    int          `json:"unknown,omitempty"`
	Exit       *int         `json:"exit,omitempty"`
	ChildExit  *int         `json:"child_exit,omitempty"` // when the install proxy ran a child
	Proxy      ProxyVerdict `json:"proxy_verdict,omitempty"`
	Database   string       `json:"database,omitempty"`    // fresh, stale or missing, after any sync
	AgeSeconds *int64       `json:"age_seconds,omitempty"` // data age (now - verified_at) when answered
	SyncUs     int64        `json:"sync_us,omitempty"`
	Severities Counts       `json:"severities,omitempty"` // findings by worst severity, malware apart
	Skipped    int          `json:"skipped,omitempty"`    // lockfile entries a scan could not check

	// Spans are the command's phases, in recorder order. Parents precede
	// children. Some concurrent phases are appended when they finish.
	// DroppedSpans counts those past MaxSpans or MaxLineBytes; Truncated
	// says spans were dropped to keep the line under MaxLineBytes.
	Spans        []Span `json:"spans,omitempty"`
	DroppedSpans int    `json:"dropped_spans,omitempty"`
	Truncated    bool   `json:"truncated,omitempty"`
}

// SourceSync is the privacy-limited result of syncing an optional source.
type SourceSync struct {
	Name      string    `json:"name"`
	Outcome   string    `json:"outcome"`
	Bytes     int64     `json:"bytes,omitempty"`
	Files     int       `json:"files,omitempty"`
	Reused    int       `json:"reused,omitempty"`
	ErrorCode ErrorCode `json:"error_code,omitempty"`
}

// Counts are findings by severity: "malware", "critical", "high", ….
type Counts map[string]int

// ProxyVerdict is what the install proxy observed, independent of the exit
// status of the wrapper or child. No refusal does not imply full coverage.
type ProxyVerdict string

const (
	ProxyNoRefusal ProxyVerdict = "no_refusal"
	ProxyRefused   ProxyVerdict = "refused"
	ProxyNoAnswer  ProxyVerdict = "no_answer"
)

func (v ProxyVerdict) Valid() bool {
	return v == ProxyNoRefusal || v == ProxyRefused || v == ProxyNoAnswer
}

// ErrorCode is the category of a failure: a closed set, so the log can be
// counted by cause without reading free text.
type ErrorCode string

// Error codes, in Event.ErrorCode.
const (
	ErrTimeout  ErrorCode = "timeout"  // a deadline passed: the network, a --sync-timeout
	ErrDNS      ErrorCode = "dns"      // a host name did not resolve
	ErrNetwork  ErrorCode = "network"  // a connection refused, reset or unreachable
	ErrHTTP4xx  ErrorCode = "http_4xx" // the registry answered 4xx (401/403: credentials)
	ErrHTTP5xx  ErrorCode = "http_5xx" // the registry answered 5xx
	ErrChecksum ErrorCode = "checksum" // a download did not match its digest
	ErrRollback ErrorCode = "rollback" // the stream named an older bundle than the installed one
	ErrBackoff  ErrorCode = "backoff"  // a recent failure: not retrying yet
	ErrDisk     ErrorCode = "disk"     // a file could not be read or written
	ErrLock     ErrorCode = "lock"     // another sync held the lock too long
	ErrCanceled ErrorCode = "canceled" // the command was interrupted
	ErrUsage    ErrorCode = "usage"    // bad arguments or input
	ErrOther    ErrorCode = "other"    // none of the above
)

// Dir is the log directory: $FASTVULN_LOG_DIR, else the user's state
// directory, never the cache. One log serves every database of the user. A
// cache is what CI jobs save and restore and cleaners wipe; a log there
// would travel between machines and vanish with it.
//
//	Linux, BSD  $XDG_STATE_HOME/fastvuln/logs, else ~/.local/state/fastvuln/logs
//	macOS       ~/Library/Logs/fastvuln
//	Windows     %LOCALAPPDATA%\fastvuln\logs
func Dir() (string, error) {
	return dirFor(runtime.GOOS, os.Getenv, os.UserHomeDir)
}

func dirFor(goos string, getenv func(string) string, home func() (string, error)) (string, error) {
	if d := getenv("FASTVULN_LOG_DIR"); d != "" {
		return d, nil
	}
	switch goos {
	case "windows":
		if d := getenv("LOCALAPPDATA"); d != "" {
			return filepath.Join(d, "fastvuln", "logs"), nil
		}
		return "", errors.New("events: %LOCALAPPDATA% is not set (set FASTVULN_LOG_DIR)")
	case "darwin", "ios":
		h, err := home()
		if err != nil {
			return "", fmt.Errorf("events: %w (set FASTVULN_LOG_DIR)", err)
		}
		return filepath.Join(h, "Library", "Logs", "fastvuln"), nil
	}
	if d := getenv("XDG_STATE_HOME"); filepath.IsAbs(d) { // the spec ignores a relative one
		return filepath.Join(d, "fastvuln", "logs"), nil
	}
	h, err := home()
	if err != nil {
		return "", fmt.Errorf("events: %w (set FASTVULN_LOG_DIR)", err)
	}
	return filepath.Join(h, ".local", "state", "fastvuln", "logs"), nil
}

// Retention is how long Prune keeps daily files: $FASTVULN_LOG_DAYS days,
// else DefaultRetention.
func Retention() time.Duration {
	if n, err := strconv.ParseInt(os.Getenv("FASTVULN_LOG_DAYS"), 10, 64); err == nil && n > 0 && n <= (1<<63-1)/int64(dayLength) {
		return time.Duration(n) * dayLength
	}
	return DefaultRetention
}

const (
	filePrefix = "events-"
	fileSuffix = ".jsonl"
	dateLayout = "2006-01-02"
	dayLength  = 24 * time.Hour
)

// FileName is the daily file for t: events-YYYY-MM-DD.jsonl, by UTC date.
func FileName(t time.Time) string {
	return filePrefix + t.UTC().Format(dateLayout) + fileSuffix
}

// fileDate parses a daily file's name; ok false for any other file.
func fileDate(name string) (time.Time, bool) {
	s, ok := strings.CutPrefix(name, filePrefix)
	if !ok {
		return time.Time{}, false
	}
	if s, ok = strings.CutSuffix(s, fileSuffix); !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(dateLayout, s)
	return t, err == nil && len(s) == len(dateLayout) && FileName(t) == name
}

// Marshal encodes ev as one line, newline included. It drops spans if
// necessary, and refuses to write a line that still exceeds MaxLineBytes.
func Marshal(ev *Event) ([]byte, error) {
	at, err := ev.At.MarshalJSON()
	if err != nil {
		return nil, err
	}
	ev.V = Version
	b := appendEvent(make([]byte, 0, 1024), ev, at)
	if len(b) >= MaxLineBytes && len(ev.Spans) > 0 {
		ev.DroppedSpans += len(ev.Spans)
		ev.Spans, ev.Truncated = nil, true
		b = appendEvent(b[:0], ev, at)
	}
	if len(b) >= MaxLineBytes {
		return nil, errors.New("events: line exceeds MaxLineBytes")
	}
	return append(b, '\n'), nil
}

// WriteLine appends a complete JSON line to the daily file of at in dir.
func WriteLine(dir string, at time.Time, line []byte) error {
	d, err := openLogDirectory(dir, true)
	if err != nil {
		return err
	}
	defer d.Close() //nolint:errcheck // no buffered writes
	return d.writeLine(context.Background(), at, line)
}

// WriteCurrentLine selects the UTC day at append time, independently of
// the event's start time. It also attempts retention once per UTC day.
func WriteCurrentLine(ctx context.Context, dir string, line []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d, err := openLogDirectory(dir, true)
	if err != nil {
		return err
	}
	defer d.Close() //nolint:errcheck // no buffered writes
	now := time.Now()
	err = d.writeLine(ctx, now, line)
	if ctx.Err() == nil {
		_ = d.pruneDaily(ctx, now)
	}
	return err
}

func (d logDirectory) writeLine(ctx context.Context, at time.Time, line []byte) error {
	if len(line) == 0 || len(line) > MaxLineBytes || line[len(line)-1] != '\n' {
		return errors.New("events: expected a complete bounded line")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := d.openFile(FileName(at), true)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // no buffered writes
	if err := lockFile(f, false); err != nil {
		return err
	}
	// Hold the lock from checking the tail through the single write. If
	// any prior writer ran out of disk, fence off its incomplete line.
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if size > 0 {
		var tail [1]byte
		if _, err := f.ReadAt(tail[:], size-1); err != nil {
			return err
		}
		if tail[0] != '\n' {
			line = append([]byte{'\n'}, line...)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	n, err := writeOnce(f, line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	return err
}

// Append writes ev as one line to its day's file in dir.
func Append(dir string, ev Event) error {
	b, err := Marshal(&ev)
	if err != nil {
		return err
	}
	return WriteLine(dir, ev.At, b)
}

// The checked directory handle anchors all opens, listings and removals,
// even if the path used to open it is renamed.
type logDirectory struct{ *os.File }

type entryState struct {
	size     int64
	modified time.Time
}

var errUnsafeEntry = errors.New("events: unsafe log entry")

const retentionMarker = ".pruned"

func (d logDirectory) pruneDaily(ctx context.Context, now time.Time) error {
	day := now.UTC().Truncate(dayLength)
	if st, err := d.fileState(retentionMarker); err == nil && st.size > 0 && !st.modified.Before(day) {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := d.openFile(retentionMarker, true)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // no buffered writes
	if err := lockFile(f, true); err != nil {
		return err // another process may be pruning
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	// A newly created marker already has today's mtime. It remains
	// empty until the first prune completes.
	if st.Size() != 0 && !st.ModTime().Before(day) {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.prune(ctx, now, Retention(), MaxLogBytes); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if n, err := writeOnce(f, []byte{'1'}); err != nil {
		return err
	} else if n != 1 {
		return io.ErrShortWrite
	}
	return nil
}

// Prune deletes old daily files, then the oldest ones while their total
// exceeds maxBytes. It spares yesterday, today and future dates.
func Prune(dir string, now time.Time, keep time.Duration, maxBytes int64) error {
	d, err := openLogDirectory(dir, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close() //nolint:errcheck // read only
	return d.prune(context.Background(), now, keep, maxBytes)
}

func (d logDirectory) prune(ctx context.Context, now time.Time, keep time.Duration, maxBytes int64) error {
	names, err := d.files(time.Time{})
	if err != nil {
		return err
	}
	spared := now.UTC().Truncate(dayLength).Add(-dayLength)
	type file struct {
		name string
		size int64
		old  bool
	}
	var all []file
	var errs []error
	var total uint64
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		st, err := d.fileState(name)
		if err != nil {
			if !errors.Is(err, errUnsafeEntry) && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		total += uint64(st.size)
		day, _ := fileDate(name)
		if day.Before(spared) {
			all = append(all, file{name, st.size, day.Add(dayLength).Before(now.Add(-max(0, keep)))})
		}
	}
	for _, f := range all {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !f.old && total <= uint64(max(0, maxBytes)) {
			break
		}
		if err := d.removeFile(f.name); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		total -= uint64(f.size)
	}
	return errors.Join(errs...)
}

func (d logDirectory) files(since time.Time) ([]string, error) {
	ents, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	first := since.UTC().Truncate(dayLength)
	var names []string
	for _, e := range ents {
		if e.Type().IsRegular() {
			if day, ok := fileDate(e.Name()); ok && !day.Before(first) {
				names = append(names, e.Name())
			}
		}
	}
	slices.Sort(names) // the date sorts as text
	return names, nil
}

// Read returns the events in dir at or after since, oldest file first.
// Lines it cannot parse are counted in bad and skipped.
func Read(dir string, since time.Time) (evs []Event, bad int, err error) {
	bad, err = Visit(dir, since, func(ev Event) { evs = append(evs, ev) })
	if err != nil {
		return nil, 0, err
	}
	return evs, bad, nil
}

// Visit calls each for one matching event at a time, oldest file first.
// Lines it cannot parse are counted in bad and skipped.
func Visit(dir string, since time.Time, each func(Event)) (bad int, err error) {
	d, err := openLogDirectory(dir, false)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer d.Close() //nolint:errcheck // read only
	names, err := d.files(since)
	if err != nil {
		return 0, err
	}
	for _, name := range names {
		n, err := d.readFile(name, func(ev Event) {
			if !ev.At.Before(since) {
				each(ev)
			}
		})
		bad += n
		if err != nil {
			return bad, fmt.Errorf("events: %s: %w", name, err)
		}
	}
	return bad, nil
}

// Last returns the last n matching events, oldest first. It scans the
// newest files first, keeping only the results that could still be returned.
func Last(dir string, n int, keep func(Event) bool) (evs []Event, bad int, err error) {
	if n <= 0 {
		return nil, 0, nil
	}
	d, err := openLogDirectory(dir, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer d.Close() //nolint:errcheck // read only
	names, err := d.files(time.Time{})
	if err != nil {
		return nil, 0, err
	}
	for i := len(names) - 1; i >= 0 && len(evs) < n; i-- {
		var day []Event
		next, limit := 0, n-len(evs)
		b, err := d.readFile(names[i], func(ev Event) {
			if keep != nil && !keep(ev) {
				return
			}
			if len(day) < limit {
				day = append(day, ev)
				return
			}
			day[next] = ev
			next = (next + 1) % limit
		})
		bad += b
		if err != nil {
			return nil, 0, fmt.Errorf("events: %s: %w", names[i], err)
		}
		for j := len(day) - 1; j >= 0; j-- {
			evs = append(evs, day[(next+j)%len(day)])
		}
	}
	slices.Reverse(evs)
	return evs, bad, nil
}

func (d logDirectory) readFile(name string, each func(Event)) (bad int, err error) {
	f, err := d.openFile(name, false)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, errUnsafeEntry) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close() //nolint:errcheck // read only
	r := bufio.NewReaderSize(f, MaxLineBytes)
	discard := false
	for {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if !discard {
				bad++
				discard = true
			}
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if !discard && len(line) > 0 {
					bad++
				}
				return bad, nil
			}
			return bad, err
		}
		if discard {
			discard = false
			continue
		}
		var ev Event
		if json.Unmarshal(line, &ev) != nil || ev.V != Version {
			bad++
		} else {
			each(ev)
		}
	}
}
