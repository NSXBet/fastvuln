// Package events is fastvuln's local metrics log: one JSON line per
// command (a sync, a check, a scan), with the phases it went through, in a
// daily file under the cache root's logs directory, read back by
// `fastvuln stats` and `fastvuln trace`.
//
// It records counts, durations, outcomes and advisory ids, never package
// names, versions or paths: the log would otherwise be an inventory of a
// machine's dependencies. Span attributes are integers, booleans or
// declared enum values (Value), so no free text reaches the log through
// them; the one free text field, Error, is clipped and has the home
// directory replaced by ~. Files are 0600 in a 0700 directory. Nothing is
// sent anywhere. Writing is best effort: a caller must never turn a failure
// to log into a different verdict.
package events

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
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
// DroppedSpans), then advisories (Truncated), so a scan of a huge tree
// cannot write an unbounded line.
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
	// TRACEPARENT it was started with, and names that span its parent.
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

	// Outcome is a sync's (or a check's inline sync's); empty when it
	// failed. Error and ErrorCode say why a sync failed, or why a command
	// failed before it had an answer (then a check has no Database).
	Outcome   string    `json:"outcome,omitempty"`
	Error     string    `json:"error,omitempty"`
	ErrorCode ErrorCode `json:"error_code,omitempty"`
	// Bytes is what the sync downloaded of the bundle: the compressed size
	// of the Files it fetched. Reused counts the files it took from the
	// database it replaced, because they had not changed.
	Bytes  int64 `json:"bytes,omitempty"`
	Files  int   `json:"files,omitempty"`
	Reused int   `json:"reused,omitempty"`

	// Check (and scan). SyncUs is the part of DurationUs spent on the sync in
	// front of it (check --sync), with that sync's outcome in Outcome.
	Queries    int      `json:"queries,omitempty"`
	Vulnerable int      `json:"vulnerable,omitempty"`
	Malware    int      `json:"malware,omitempty"`
	Unknown    int      `json:"unknown,omitempty"`
	Exit       *int     `json:"exit,omitempty"`
	Database   string   `json:"database,omitempty"`    // fresh, stale or missing, after any sync
	AgeSeconds *int64   `json:"age_seconds,omitempty"` // data age (now - verified_at) when answered
	SyncUs     int64    `json:"sync_us,omitempty"`
	Advisories []string `json:"advisories,omitempty"` // primary ids of the findings
	Severities Counts   `json:"severities,omitempty"` // findings by worst severity, malware apart
	Skipped    int      `json:"skipped,omitempty"`    // lockfile entries a scan could not check

	// Spans are the command's phases, in the order they started.
	// DroppedSpans counts those past MaxSpans or MaxLineBytes; Truncated
	// says advisories were dropped to keep the line under MaxLineBytes.
	Spans        []Span `json:"spans,omitempty"`
	DroppedSpans int    `json:"dropped_spans,omitempty"`
	Truncated    bool   `json:"truncated,omitempty"`
}

// Counts are findings by severity: "malware", "critical", "high", ….
type Counts map[string]int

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

// maxErrorText is how many bytes of Error are kept.
const maxErrorText = 200

// ErrorText is s fit for Error: the home directory replaced by ~, clipped.
func ErrorText(s string) string {
	if home, err := os.UserHomeDir(); err == nil && len(home) > 1 {
		s = strings.ReplaceAll(s, home, "~")
	}
	if len(s) > maxErrorText {
		return s[:maxErrorText] + "…"
	}
	return s
}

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
	if n, err := strconv.Atoi(os.Getenv("FASTVULN_LOG_DAYS")); err == nil && n > 0 {
		return time.Duration(n) * 24 * time.Hour
	}
	return DefaultRetention
}

const (
	filePrefix = "events-"
	fileSuffix = ".jsonl"
	dateLayout = "2006-01-02"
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
	return t, err == nil
}

// Marshal encodes ev as one line, newline included, at the current
// Version, at most MaxLineBytes: past it the spans go first, then
// advisories from the end, and ev records what went.
func Marshal(ev *Event) ([]byte, error) {
	ev.V = Version
	b := appendEvent(make([]byte, 0, 1024), ev)
	if len(b) >= MaxLineBytes && len(ev.Spans) > 0 {
		ev.DroppedSpans += len(ev.Spans)
		ev.Spans = nil
		b = appendEvent(b[:0], ev)
	}
	for len(b) >= MaxLineBytes && len(ev.Advisories) > 0 {
		ev.Advisories, ev.Truncated = ev.Advisories[:len(ev.Advisories)/2], true
		b = appendEvent(b[:0], ev)
	}
	if len(b) >= MaxLineBytes { // only free text is left to blame
		ev.Error, ev.Truncated = "", true
		b = appendEvent(b[:0], ev)
	}
	return append(b, '\n'), nil
}

// WriteLine appends line to the daily file of at in dir, creating the
// directory 0700 and the file 0600. One write per line: appends from
// concurrent processes do not interleave. No fsync: a line lost to a crash
// is a metric lost, not data.
func WriteLine(dir string, at time.Time, line []byte) error {
	f, err := os.OpenFile(filepath.Join(dir, FileName(at)), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if errors.Is(err, os.ErrNotExist) {
		if err = os.MkdirAll(dir, 0o700); err == nil {
			f, err = os.OpenFile(filepath.Join(dir, FileName(at)), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		}
	}
	if err != nil {
		return err
	}
	_, err = f.Write(line)
	if cerr := f.Close(); err == nil {
		err = cerr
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

// Prune deletes the daily files in dir whose day ended more than keep
// before now, then the oldest ones while the files total more than
// maxBytes. Today's and yesterday's files (and later ones, from a clock
// that moved) are never deleted nor truncated: a process may be appending
// to them, yesterday's included around midnight UTC. A missing directory
// is not an error.
//
// It takes no lock: two processes pruning at once (two databases' syncs
// share the log) list the same files and delete them in the same order,
// oldest first, so together they delete what one would, and a file the
// other removed first is skipped.
func Prune(dir string, now time.Time, keep time.Duration, maxBytes int64) error {
	if dir == "" {
		return nil
	}
	names, err := files(dir, time.Time{}) // oldest first
	if err != nil {
		return err
	}
	spared := now.UTC().Truncate(24*time.Hour).Add(-24 * time.Hour) // yesterday and later stay
	type file struct {
		name string
		size int64
		old  bool
	}
	all := make([]file, 0, len(names))
	var total int64
	for _, name := range names {
		day, _ := fileDate(name)
		if !day.Before(spared) {
			continue
		}
		var size int64
		if fi, err := os.Stat(filepath.Join(dir, name)); err == nil {
			size = fi.Size()
		}
		all = append(all, file{name, size, now.Sub(day.Add(24*time.Hour)) > keep})
		total += size
	}
	for _, name := range names { // the spared files count, never go
		if day, _ := fileDate(name); !day.Before(spared) {
			if fi, err := os.Stat(filepath.Join(dir, name)); err == nil {
				total += fi.Size()
			}
		}
	}
	var errs []error
	for _, f := range all {
		if !f.old && total <= maxBytes {
			continue
		}
		if err := os.Remove(filepath.Join(dir, f.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		total -= f.size
	}
	return errors.Join(errs...)
}

// files are the daily files in dir from the day of since on, oldest first.
func files(dir string, since time.Time) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	first := since.UTC().Truncate(24 * time.Hour)
	var names []string
	for _, e := range ents {
		if day, ok := fileDate(e.Name()); ok && !day.Before(first) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // the date sorts as text
	return names, nil
}

// Read returns the events in dir at or after since, oldest file first.
// Lines it cannot parse (another format version, a torn write) are counted
// in bad and skipped.
func Read(dir string, since time.Time) (evs []Event, bad int, err error) {
	names, err := files(dir, since)
	if err != nil {
		return nil, 0, err
	}
	for _, name := range names {
		n, err := readFile(filepath.Join(dir, name), func(ev Event) {
			if !ev.At.Before(since) {
				evs = append(evs, ev)
			}
		})
		bad += n
		if err != nil {
			return nil, 0, fmt.Errorf("events: %s: %w", name, err)
		}
	}
	return evs, bad, nil
}

// Last returns the last n events in dir that keep accepts, oldest first,
// reading the newest files first and stopping once it has n.
func Last(dir string, n int, keep func(Event) bool) (evs []Event, bad int, err error) {
	names, err := files(dir, time.Time{})
	if err != nil {
		return nil, 0, err
	}
	for i := len(names) - 1; i >= 0 && len(evs) < n; i-- {
		var day []Event
		b, err := readFile(filepath.Join(dir, names[i]), func(ev Event) {
			if keep == nil || keep(ev) {
				day = append(day, ev)
			}
		})
		bad += b
		if err != nil {
			return nil, 0, fmt.Errorf("events: %s: %w", names[i], err)
		}
		evs = append(day[max(0, len(day)-(n-len(evs))):], evs...)
	}
	return evs, bad, nil
}

func readFile(path string, each func(Event)) (bad int, err error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil // pruned meanwhile
	}
	if err != nil {
		return 0, err
	}
	defer f.Close() //nolint:errcheck // read only
	r := bufio.NewReader(f)
	for {
		line, rerr := r.ReadBytes('\n')
		if len(line) > 0 {
			var ev Event
			if json.Unmarshal(line, &ev) != nil || ev.V != Version {
				bad++
			} else {
				each(ev)
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return bad, nil
			}
			return bad, rerr
		}
	}
}
