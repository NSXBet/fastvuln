package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// addTriggerFlag is who runs this command, recorded with its metrics.
func addTriggerFlag(fs *flag.FlagSet) *string {
	def := os.Getenv("FASTVULN_TRIGGER")
	if def == "" {
		def = "cli"
	}
	return fs.String("trigger", def, `who runs this, recorded in the metrics log: "cli", "timer", "install:bun", … (default $FASTVULN_TRIGGER, else cli)`)
}

func syncEvent(trigger string, start time.Time, res *fastvuln.SyncResult, err error) events.Event {
	ev := events.Event{Kind: events.KindSync, SyncAttempt: true, At: start.UTC(), Trigger: trigger, DurationUs: time.Since(start).Microseconds()}
	if err != nil {
		ev.ErrorCode = errorCode(err)
		return ev
	}
	ev.Outcome, ev.Bytes, ev.Files, ev.Reused = string(res.Outcome), res.Bytes, res.Files, res.Reused
	return ev
}

// checkEvent records only OSV finding counts and no finding IDs.
func checkEvent(trigger string, start time.Time, rep *fastvuln.Report) events.Event {
	counts := rep.OSVSummary()
	ev := events.Event{
		Kind: events.KindCheck, At: start.UTC(), Trigger: trigger, DurationUs: time.Since(start).Microseconds(),
		Queries: counts.Queries, Vulnerable: counts.Vulnerable, Malware: counts.Malware, Unknown: counts.Unknown,
		Database: string(rep.Database.Status), AgeSeconds: rep.Database.AgeSeconds, Skipped: len(rep.Skipped),
	}
	if rep.Sync != nil {
		ev.SyncUs = rep.Sync.DurationMs * 1000
		if rep.Sync.Error != "" {
			ev.ErrorCode = events.ErrOther // refined by a caller that has the error
		}
	}
	for _, r := range rep.Results {
		for _, f := range r.Findings {
			if f.Source == fastvuln.AikidoName {
				continue
			}
			if ev.Severities == nil {
				ev.Severities = events.Counts{}
			}
			if f.Kind == vulndb.KindMalware {
				ev.Severities["malware"]++
			} else {
				ev.Severities[f.Severity.String()]++
			}
		}
	}
	return ev
}

// status prints the two clocks: when this machine last reached the stream,
// and how old the data is, against the gate.
func status(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbf := addDBFlags(fs)
	maxAge := fs.Duration("max-age", fastvuln.DefaultMaxAge, "the gate to compare the data age with")
	jsonOut := fs.Bool("json", false, "print as JSON")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	db, err := dbf.open()
	if err != nil {
		fmt.Fprintf(stderr, "status: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	st, stateErr := db.primaryState()
	now := time.Now()
	if *maxAge == 0 {
		*maxAge = fastvuln.DefaultMaxAge
	}
	sources := db.sourceStatuses(st, stateErr, now, *maxAge)
	freshness, _ := st.Freshness(now, *maxAge)
	primary := sources[0]
	out := statusOut{Dir: db.Dir(), Sources: sources, Database: fastvuln.Database{
		Status: freshness, VerifiedAt: primary.VerifiedAt, AgeSeconds: primary.AgeSeconds,
		CheckedAt: primary.CheckedAt, MaxAgeSeconds: int64(*maxAge / time.Second),
	}}
	if st != nil {
		out.Origin, out.Bundle, out.Shards = statusOrigin(st.Origin), st.BundleSha256, st.Shards
		out.Database.Source, out.Database.BuiltAt = st.Source, &st.BuiltAt
		if !st.FailedAt.IsZero() {
			out.Database.FailedAt = &st.FailedAt
		}
	}
	if evs, _, err := events.Last(logDir(), 1, func(ev events.Event) bool { return syncOf(ev) != nil }); err == nil && len(evs) == 1 {
		last := *syncOf(evs[0])
		out.LastSync = &last
	}
	code := fastvuln.ExitClean
	if out.Database.Status != localdb.Fresh {
		code = fastvuln.ExitNoAnswer
	}
	if *jsonOut {
		writeMetricsJSON(stdout, out, true)
		return code
	}
	fmt.Fprintf(stdout, "database   %s\n", out.Dir)
	if st != nil {
		if out.Origin != "" {
			fmt.Fprintf(stdout, "origin     %s\n", out.Origin)
		}
		fmt.Fprintf(stdout, "shards     %s\n", strings.Join(st.Shards, ","))
	}
	fmt.Fprintf(stdout, "max age    %s\n", *maxAge)
	for _, source := range out.Sources {
		writeSourceStatus(stdout, source, "", now)
	}
	return code
}

type statusOut struct {
	Dir      string            `json:"dir"`
	Origin   string            `json:"origin,omitempty"`
	Bundle   string            `json:"bundle_sha256,omitempty"`
	Shards   []string          `json:"shards,omitempty"`
	Database fastvuln.Database `json:"database"`
	LastSync *events.Event     `json:"last_sync,omitempty"`
	Sources  []sourceStatus    `json:"sources"`
}

// stats summarises the metrics log over a window.
func stats(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbf := addDBFlags(fs)
	since := fs.Duration("since", 24*time.Hour, "the window to summarise")
	jsonOut := fs.Bool("json", false, "print the summary as JSON")
	raw := fs.Bool("events", false, "print the raw events (JSON lines) instead of a summary")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	db, err := dbf.open()
	if err != nil {
		fmt.Fprintf(stderr, "stats: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	acc := newStatsAccumulator()
	feedSyncs := map[string]*sourceSyncStats{}
	visit := func(ev events.Event) {
		acc.add(ev)
		for _, src := range ev.Sources {
			if src.Name != fastvuln.AikidoName {
				continue
			}
			trigger := logTrigger(ev.Trigger)
			s := feedSyncs[trigger]
			if s == nil {
				s = &sourceSyncStats{Trigger: trigger, Outcomes: map[string]int{}}
				feedSyncs[trigger] = s
			}
			s.add(src)
		}
	}
	if *raw {
		visit = func(ev events.Event) { writeMetricsJSON(stdout, ev, false) }
	}
	now := time.Now()
	bad, err := events.Visit(logDir(), now.Add(-*since), visit)
	if err != nil {
		fmt.Fprintf(stderr, "stats: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	if bad > 0 {
		fmt.Fprintf(stderr, "stats: skipped %d lines of another format version, or torn\n", bad)
	}
	if *raw {
		return fastvuln.ExitClean
	}
	sum := acc.summary(*since, bad)
	st, stateErr := db.primaryState()
	sources := db.sourceStatuses(st, stateErr, now, fastvuln.DefaultMaxAge)
	osv := sourceStats{sourceStatus: sources[0], Syncs: make([]sourceSyncStats, 0, len(sum.Syncs))}
	for _, s := range sum.Syncs {
		osv.Syncs = append(osv.Syncs, sourceSyncStats{Trigger: s.Trigger, Count: s.Count, Outcomes: s.Outcomes, Bytes: s.Bytes, Files: s.Files, Reused: s.Reused})
	}
	feed := sourceStats{sourceStatus: sources[1], Syncs: make([]sourceSyncStats, 0, len(feedSyncs))}
	for _, s := range feedSyncs {
		feed.Syncs = append(feed.Syncs, *s)
	}
	sort.Slice(feed.Syncs, func(i, j int) bool { return feed.Syncs[i].Trigger < feed.Syncs[j].Trigger })
	sum.Sources = []sourceStats{osv, feed}
	if *jsonOut {
		writeMetricsJSON(stdout, sum, true)
		return fastvuln.ExitClean
	}
	writeStats(stdout, sum)
	for _, source := range sum.Sources {
		var count, failed int
		for _, sync := range source.Syncs {
			count += sync.Count
			failed += sync.Outcomes["failed"]
		}
		writeSourceStatus(stdout, source.sourceStatus, fmt.Sprintf("%d syncs, %d failed, ", count, failed), now)
	}
	return fastvuln.ExitClean
}

type sourceStats struct {
	sourceStatus
	Syncs []sourceSyncStats `json:"syncs"`
}

type sourceSyncStats struct {
	Trigger  string         `json:"trigger"`
	Count    int            `json:"count"`
	Outcomes map[string]int `json:"outcomes"`
	Bytes    int64          `json:"bytes"`
	Files    int            `json:"files"`
	Reused   int            `json:"reused"`
}

func (s *sourceSyncStats) add(src events.SourceSync) {
	s.Count++
	outcome := statsOutcome(src.Outcome)
	if src.ErrorCode != "" {
		outcome = "failed"
	}
	s.Outcomes[outcome]++
	s.Bytes += src.Bytes
	s.Files += src.Files
	s.Reused += src.Reused
}

// Summary is `stats --json`.
type Summary struct {
	// FormatVersion is the version of the lines summarised; SkippedLines
	// counts those of another version, or torn, left out.
	FormatVersion int          `json:"format_version"`
	SkippedLines  int          `json:"skipped_lines"`
	SinceSeconds  int64        `json:"since_seconds"`
	Syncs         []SyncStats  `json:"syncs"`
	Checks        []CheckStats `json:"checks"`
	// Process is the whole process per kind of command; Phases are where
	// the time went inside the commands that recorded their phases.
	Process []ProcessStats `json:"process"`
	Phases  []PhaseStats   `json:"phases"`
	Sources []sourceStats  `json:"sources,omitempty"`
}

// ProcessStats are the processes of one kind of command (check, sync): wall
// time from the process's start, CPU (user + system) and peak RSS.
type ProcessStats struct {
	Kind     string      `json:"kind"`
	Count    int         `json:"count"`
	Wall     Percentiles `json:"wall_us"`
	Command  Percentiles `json:"command_us"` // the command's own part
	CPU      Percentiles `json:"cpu_us"`
	MaxRSSKB Percentiles `json:"max_rss_kb"`
	Failed   int         `json:"failed"` // ended with no answer: an error before the report
}

// PhaseStats are one span name within one kind of command. Share is the
// phase's total time over the total time of the commands of that kind that
// recorded phases; nested phases count inside their parent's share too.
type PhaseStats struct {
	Kind     string      `json:"kind"`
	Name     string      `json:"name"`
	Depth    int         `json:"depth"` // nesting, 0 for a root phase
	Count    int         `json:"count"`
	Duration Percentiles `json:"duration_us"`
	Share    float64     `json:"share"`
}

// SyncStats are the syncs of one trigger.
type SyncStats struct {
	Trigger  string         `json:"trigger"`
	Count    int            `json:"count"`
	Outcomes map[string]int `json:"outcomes"`    // skipped, unchanged, verified, installed, failed
	Bytes    int64          `json:"bytes"`       // downloaded: the compressed files that had changed
	Files    int            `json:"files"`       // files downloaded
	Reused   int            `json:"reused"`      // files kept from the database a sync replaced
	Duration Percentiles    `json:"duration_us"` // of the syncs that reached the network
}

// CheckStats are the checks of one trigger.
type CheckStats struct {
	Trigger       string                      `json:"trigger"`
	Count         int                         `json:"count"`
	Queries       int                         `json:"queries"`
	Duration      Percentiles                 `json:"duration_ms"`
	PerPackageUs  float64                     `json:"per_package_us"` // total check time (sync excluded) / packages
	SyncedInline  int                         `json:"synced_inline"`  // checks whose sync reached the network
	SyncUs        Percentiles                 `json:"sync_us"`        // of those
	SyncFailed    int                         `json:"sync_failed"`    // checks whose sync failed
	Exit          map[int]int                 `json:"exit"`           // 0 clean, 1 findings, 2 no answer, 256 outside the byte range
	ProxyVerdicts map[events.ProxyVerdict]int `json:"proxy_verdicts,omitempty"`
	Findings      int                         `json:"findings"` // vulnerable results
	Malware       int                         `json:"malware"`
	Severities    map[string]int              `json:"severities,omitempty"`
	DataAge       Percentiles                 `json:"data_age_seconds"` // how old the answers were
}

// Percentiles of a sample; zero when empty.
type Percentiles struct {
	P50 int64 `json:"p50"`
	P95 int64 `json:"p95"`
	Max int64 `json:"max"`
}

// byteSize prints a byte count in the unit that keeps it readable: a sync
// after a delta moves about a kilobyte, a first sync megabytes.
func byteSize(n int64) string {
	switch {
	case n >= 1e6:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.1f kB", float64(n)/1e3)
	}
	return fmt.Sprintf("%d B", n)
}

func writeStats(w io.Writer, s Summary) {
	fmt.Fprintf(w, "last %s\n", time.Duration(s.SinceSeconds)*time.Second)
	if len(s.Process) == 0 {
		fmt.Fprintln(w, "no events")
		return
	}
	if len(s.Syncs) > 0 {
		fmt.Fprintln(w, "\nsyncs        count  skipped unchanged verified installed failed  files reused  downloaded  p50 ms  p95 ms  max ms")
		for _, x := range s.Syncs {
			o := x.Outcomes
			fmt.Fprintf(w, "%-12s %5d  %7d %9d %8d %9d %6d  %5d %6d  %10s  %6.1f  %6.1f  %6.1f\n", terminalText(x.Trigger), x.Count,
				o["skipped"], o["unchanged"], o["verified"], o["installed"], o["failed"], x.Files, x.Reused, byteSize(x.Bytes),
				ms(x.Duration.P50), ms(x.Duration.P95), ms(x.Duration.Max))
		}
	}
	if len(s.Checks) > 0 {
		fmt.Fprintln(w, "\nchecks       count  packages  p50 ms  p95 ms  µs/pkg  synced (p95 ms)  sync failed  exit 0/1/2  data age p95")
		for _, x := range s.Checks {
			fmt.Fprintf(w, "%-12s %5d  %8d  %6.1f  %6.1f  %6.1f  %6d (%6.0f)  %11d  %3d/%d/%d  %s\n", terminalText(x.Trigger), x.Count, x.Queries,
				ms(x.Duration.P50), ms(x.Duration.P95), x.PerPackageUs, x.SyncedInline, ms(x.SyncUs.P95), x.SyncFailed,
				x.Exit[0], x.Exit[1], x.Exit[2], (time.Duration(x.DataAge.P95) * time.Second).String())
		}
	}
	writeProcess(w, s.Process)
	writePhases(w, s.Phases)
}

// syncOf is the sync ev tells of: a sync line, or the sync a check ran
// first (check --sync, its refresh phase), as a sync line would have it;
// nil for neither. One process writes one line, so a sync is counted once
// whichever line holds it.
func syncOf(ev events.Event) *events.Event {
	if !ev.SyncAttempt {
		return nil
	}
	switch ev.Kind {
	case events.KindSync:
		return &ev
	case events.KindCheck:
		sync := &events.Event{
			V: ev.V, Kind: events.KindSync, SyncAttempt: true, At: ev.At, Trigger: ev.Trigger, DurationUs: ev.SyncUs,
			Outcome: ev.Outcome, TraceID: ev.TraceID, SpanID: ev.SpanID, ParentSpanID: ev.ParentSpanID,
		}
		if ev.Outcome == "" {
			sync.ErrorCode = ev.ErrorCode
		}
		return sync
	}
	return nil
}

func writeProcess(w io.Writer, ps []ProcessStats) {
	if len(ps) == 0 {
		return
	}
	fmt.Fprintln(w, "\nprocess      count  failed  p50 ms  p95 ms  max ms  command p50 ms  cpu p50 ms  rss p95 MB")
	for _, p := range ps {
		fmt.Fprintf(w, "%-12s %5d  %6d  %6.2f  %6.2f  %6.2f  %14.3f  %10.2f  %10.1f\n", terminalText(p.Kind), p.Count, p.Failed,
			ms(p.Wall.P50), ms(p.Wall.P95), ms(p.Wall.Max), ms(p.Command.P50), ms(p.CPU.P50), float64(p.MaxRSSKB.P95)/1024)
	}
}

func writePhases(w io.Writer, ps []PhaseStats) {
	kind := ""
	for _, p := range ps {
		if p.Kind != kind {
			kind = p.Kind
			fmt.Fprintf(w, "\nphases of %-18s count  p50 ms  p95 ms  max ms  share\n", terminalText(kind))
		}
		name := strings.Repeat("  ", p.Depth) + terminalText(p.Name)
		fmt.Fprintf(w, "  %-26s %5d  %6.3f  %6.3f  %6.3f  %4.0f%%\n", name, p.Count,
			ms(p.Duration.P50), ms(p.Duration.P95), ms(p.Duration.Max), 100*p.Share)
	}
}

// writeMetricsJSON also escapes terminal controls that encoding/json can
// leave literal in otherwise valid JSON, without changing decoded strings.
func writeMetricsJSON(w io.Writer, v any, pretty bool) {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	if pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		return
	}
	s := raw.String()
	start := 0
	for i, r := range s {
		if r >= 0x80 && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			_, _ = io.WriteString(w, s[start:i])
			if r <= 0xffff {
				fmt.Fprintf(w, `\u%04x`, r)
			} else {
				hi, lo := utf16.EncodeRune(r)
				fmt.Fprintf(w, `\u%04x\u%04x`, hi, lo)
			}
			start = i + utf8.RuneLen(r)
		}
	}
	_, _ = io.WriteString(w, s[start:])
}

func ms(us int64) float64 { return float64(us) / 1000 }
