package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// serve is check --serve: one process for a whole install. It syncs when
// due (--sync), opens the database once, then answers one line per line:
// each input line is a JSON array of queries, each output line the report
// for it (compact JSON). The first output line is the report for no
// queries, so the caller sees the database (and the sync) before asking.
// A malformed line gets {"error": "..."} and the session goes on. At end of
// input it records one check event for the whole session and exits 0: the
// caller decides from the reports.
func serve(l *cmdLog, db *localSources, opts fastvuln.CheckOptions, rf refreshFlags, stdin io.Reader, stdout, stderr io.Writer) int {
	start := time.Now()
	synced, syncErr := rf.sync(events.WithRecorder(context.Background(), l.rec), l, db, opts.MaxAge, stderr)
	c, err := db.NewChecker(opts)
	if err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return l.fail(err)
	}
	defer c.Close()

	out := bufio.NewWriter(stdout)
	enc := json.NewEncoder(out)
	busy := time.Since(start) // time spent answering, not waiting for the caller
	session := c.Check(nil)
	session.Sync = synced
	auditOnStderr := session.SchemaVersion == fastvuln.SchemaVersion
	if auditOnStderr {
		writeExpiredPolicy(stderr, session.ExpiredPolicy)
	}
	warnSources(stderr, session)
	expired := len(session.ExpiredPolicy)
	_ = enc.Encode(session)
	_ = out.Flush()

	in := bufio.NewReader(stdin)
	for {
		line, rerr := in.ReadBytes('\n')
		if len(line) > 0 {
			t := time.Now()
			queries, err := readQueriesLine(line)
			if err != nil {
				_ = enc.Encode(map[string]string{"error": err.Error()})
			} else {
				rep := c.Check(queries)
				writeSuppressed(stderr, rep)
				_ = enc.Encode(rep)
				if auditOnStderr {
					if len(rep.ExpiredPolicy) > expired {
						writeExpiredPolicy(stderr, rep.ExpiredPolicy)
						expired = len(rep.ExpiredPolicy)
					}
				}
				merge(session, rep)
			}
			_ = out.Flush()
			busy += time.Since(t)
		}
		if rerr != nil {
			break
		}
	}
	l.answered(session, syncErr)
	l.busy = busy
	return fastvuln.ExitClean
}

// readQueriesLine reads one request line; blank lines are an empty batch.
func readQueriesLine(line []byte) ([]fastvuln.Query, error) {
	if len(bytes.TrimSpace(line)) == 0 {
		return nil, nil
	}
	return readQueries(bytes.NewReader(line))
}

// merge adds a request's answers to the session report, for its event.
func merge(session, rep *fastvuln.Report) {
	session.Results = append(session.Results, rep.Results...)
	session.Summary.Queries += rep.Summary.Queries
	session.Summary.Vulnerable += rep.Summary.Vulnerable
	session.Summary.Malware += rep.Summary.Malware
	session.Summary.Unknown += rep.Summary.Unknown
	session.Summary.Suppressed += rep.Summary.Suppressed
	session.Database = rep.Database
}
