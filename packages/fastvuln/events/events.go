// Package events is fastvuln's local metrics log: one JSON line per sync and
// per check, appended to a file next to the database, read back by
// `fastvuln stats`.
//
// It records counts, durations, outcomes and advisory ids, never package
// names, versions or paths: the log would otherwise be an inventory of a
// machine's dependencies. The file is created 0600. Writing is best effort:
// a caller must never turn a failure to log into a different verdict.
package events

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// File is the log's name in a database directory; a rotated log keeps one
// previous file, File + ".1".
const File = "events.jsonl"

// MaxSize is the size past which Rotate starts a new file.
const MaxSize = 4 << 20

// Version is the Event format version.
const Version = 1

// Kinds of Event.
const (
	KindSync  = "sync"
	KindCheck = "check"
)

// Event is one line of the log.
type Event struct {
	V    int       `json:"v"`
	Kind string    `json:"kind"`
	At   time.Time `json:"at"` // when it started
	// Trigger is who ran it: "cli", "timer", "install:bun", "install:npm", …
	Trigger    string `json:"trigger"`
	DurationUs int64  `json:"duration_us"`

	// Sync. Outcome is empty when it failed, Error set.
	Outcome string `json:"outcome,omitempty"`
	Error   string `json:"error,omitempty"`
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
}

// Counts are findings by severity: "malware", "critical", "high", ….
type Counts map[string]int

// Append writes ev as one line to the log in dir, creating it 0600.
func Append(dir string, ev Event) error {
	ev.V = Version
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, File), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	// One write per line: appends from concurrent processes do not interleave.
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Rotate moves the log aside once it passes MaxSize, keeping one previous
// file. Call it with the database's sync lock held, so two processes do not
// rotate at once; a process appending meanwhile writes to whichever file it
// opened, and nothing is lost.
func Rotate(dir string) error {
	path := filepath.Join(dir, File)
	fi, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && fi.Size() < MaxSize) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.Rename(path, path+".1")
}

// Read returns the events in dir at or after since, oldest first, from the
// previous file and the current one. Lines it cannot parse (a newer format,
// a torn write) are counted in bad and skipped.
func Read(dir string, since time.Time) (evs []Event, bad int, err error) {
	for _, name := range []string{File + ".1", File} {
		f, err := os.Open(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		r := bufio.NewReader(f)
		for {
			line, rerr := r.ReadBytes('\n')
			if len(line) > 0 {
				var ev Event
				if json.Unmarshal(line, &ev) != nil || ev.V != Version {
					bad++
				} else if !ev.At.Before(since) {
					evs = append(evs, ev)
				}
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					err = rerr
				}
				break
			}
		}
		_ = f.Close()
		if err != nil {
			return nil, 0, fmt.Errorf("events: %s: %w", name, err)
		}
	}
	return evs, bad, nil
}
