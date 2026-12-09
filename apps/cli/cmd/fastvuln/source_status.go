package main

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

type sourceStatus struct {
	Name          string           `json:"name"`
	State         string           `json:"state"`
	AgeSeconds    *int64           `json:"age_seconds,omitempty"`
	VerifiedAt    *time.Time       `json:"verified_at,omitempty"`
	CheckedAt     *time.Time       `json:"checked_at,omitempty"`
	LastSync      *time.Time       `json:"last_sync,omitempty"`
	LastErrorCode events.ErrorCode `json:"last_error_code,omitempty"`
	DroppedRows   int              `json:"dropped_rows"`
}

func (s *localSources) sourceStatuses(st *localdb.State, primaryErr error, now time.Time, maxAge time.Duration) []sourceStatus {
	primary := readSourceStatus(s.DB, fastvuln.DefaultName, st, primaryErr, now, maxAge)
	feed := sourceStatus{Name: fastvuln.AikidoName, State: "off"}
	if s.feed != nil {
		st, err := s.feed.AikidoState(*s.aikido)
		feed = readSourceStatus(s.feed, fastvuln.AikidoName, st, err, now, maxAge)
	}
	return []sourceStatus{primary, feed}
}

func (s *localSources) primaryState() (*localdb.State, error) {
	st, err := s.State()
	if err == nil && st.Source != "" && st.Source != fastvuln.DefaultName {
		return nil, errors.New("primary database does not hold OSV")
	}
	return st, err
}

func readSourceStatus(db *fastvuln.DB, name string, st *localdb.State, err error, now time.Time, maxAge time.Duration) sourceStatus {
	freshness, age := st.Freshness(now, maxAge)
	row := sourceStatus{Name: name, State: string(freshness)}
	var failedAt time.Time
	if st != nil {
		if !st.VerifiedAt.IsZero() {
			seconds := int64(age / time.Second)
			row.VerifiedAt, row.AgeSeconds = &st.VerifiedAt, &seconds
		}
		if !st.CheckedAt.IsZero() {
			row.CheckedAt, row.LastSync = &st.CheckedAt, &st.CheckedAt
		}
		failedAt = st.FailedAt
		for _, resource := range st.FeedResources {
			row.DroppedRows += resource.DroppedRows
		}
	}
	slot := localdb.DB{Dir: db.Dir()}
	if last, err := slot.SyncFailure(); err == nil && !last.At.IsZero() &&
		(row.CheckedAt == nil || last.At.After(*row.CheckedAt)) {
		failedAt = last.At
		row.LastErrorCode = safeErrorCode(last.Code)
	}
	if !failedAt.IsZero() {
		row.LastSync = &failedAt
		if row.LastErrorCode == "" {
			// Older snapshots have a timestamp and raw text, but no class.
			row.LastErrorCode = events.ErrOther
		}
	}
	if err != nil && !errors.Is(err, localdb.ErrMissing) && row.LastErrorCode == "" {
		row.LastErrorCode = errorCode(err)
	}
	if row.LastErrorCode != "" {
		row.State = "failed"
	}
	return row
}

func safeErrorCode(code string) events.ErrorCode {
	switch c := events.ErrorCode(code); c {
	case events.ErrTimeout, events.ErrDNS, events.ErrNetwork, events.ErrHTTP4xx, events.ErrHTTP5xx,
		events.ErrChecksum, events.ErrRollback, events.ErrBackoff, events.ErrDisk, events.ErrLock,
		events.ErrCanceled, events.ErrUsage:
		return c
	default:
		return events.ErrOther
	}
}

func sourceAge(row sourceStatus) string {
	if row.AgeSeconds == nil {
		return "unknown"
	}
	return (time.Duration(*row.AgeSeconds) * time.Second).String()
}

func writeSourceStatus(w io.Writer, row sourceStatus, prefix string, now time.Time) {
	when := func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return fmt.Sprintf("%s ago (%s)", now.Sub(*t).Round(time.Second), t.Local().Format(time.DateTime))
	}
	lastError := row.LastErrorCode
	if lastError == "" {
		lastError = "none"
	}
	fmt.Fprintf(w, "%s: %s%s, age %s, last sync %s, last error %s", row.Name, prefix, row.State, sourceAge(row), when(row.LastSync), lastError)
	switch row.Name {
	case fastvuln.DefaultName:
		fmt.Fprintf(w, ", verified by the publisher %s, last reached the stream %s", when(row.VerifiedAt), when(row.CheckedAt))
	case fastvuln.AikidoName:
		fmt.Fprintf(w, ", dropped %d rows", row.DroppedRows)
	}
	fmt.Fprintln(w)
}

// The OCI origin normally has no scheme. Strip any URL credentials before
// printing even if the origin came from an older state file.
func statusOrigin(origin string) string {
	if !strings.ContainsAny(origin, "@?#") {
		return origin
	}
	raw := origin
	if !strings.Contains(raw, "://") {
		raw = "//" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.User, u.RawQuery, u.Fragment, u.ForceQuery = nil, "", "", false
	return strings.TrimPrefix(u.String(), "//")
}
