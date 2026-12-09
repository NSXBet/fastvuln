package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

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
	ev := events.Event{Kind: events.KindSync, At: start.UTC(), Trigger: trigger, DurationUs: time.Since(start).Microseconds()}
	if err != nil {
		ev.Error, ev.ErrorCode = redact(err.Error()), errorCode(err)
		return ev
	}
	ev.Outcome, ev.Bytes, ev.Files, ev.Reused = string(res.Outcome), res.Bytes, res.Files, res.Reused
	return ev
}

// checkEvent describes a check or scan: counts, the exit, the data age and
// the primary ids of the findings, never package names.
func checkEvent(trigger string, start time.Time, rep *fastvuln.Report) events.Event {
	exit := rep.ExitCode()
	ev := events.Event{
		Kind: events.KindCheck, At: start.UTC(), Trigger: trigger, DurationUs: time.Since(start).Microseconds(),
		Queries: rep.Summary.Queries, Vulnerable: rep.Summary.Vulnerable, Malware: rep.Summary.Malware, Unknown: rep.Summary.Unknown,
		Exit: &exit, Database: string(rep.Database.Status), AgeSeconds: rep.Database.AgeSeconds, Skipped: len(rep.Skipped),
	}
	if rep.Sync != nil {
		ev.SyncUs = rep.Sync.DurationMs * 1000
		ev.Outcome, ev.Error = string(rep.Sync.Outcome), redact(rep.Sync.Error)
		if ev.Error != "" {
			ev.ErrorCode = events.ErrOther // refined by a caller that has the error
		}
	}
	for _, r := range rep.Results {
		for _, f := range r.Findings {
			if ev.Severities == nil {
				ev.Severities = events.Counts{}
			}
			if f.Kind == vulndb.KindMalware {
				ev.Severities["malware"]++
			} else {
				ev.Severities[f.Severity.String()]++
			}
			if len(f.IDs) > 0 && !slices.Contains(ev.Advisories, f.IDs[0]) {
				ev.Advisories = append(ev.Advisories, f.IDs[0])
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
	// An empty check reports the database exactly as a check would see it.
	rep, err := db.Check(context.Background(), nil, fastvuln.CheckOptions{MaxAge: *maxAge})
	if err != nil {
		fmt.Fprintf(stderr, "status: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	st, _ := db.State()
	out := statusOut{Dir: db.Dir(), Database: rep.Database}
	if st != nil {
		out.Origin, out.Bundle, out.Shards = st.Origin, st.BundleSha256, st.Shards
	}
	if evs, _, err := events.Last(db.LogDir(), 1, func(ev events.Event) bool { return syncOf(ev) != nil }); err == nil && len(evs) == 1 {
		last := exported(*syncOf(evs[0]))
		out.LastSync = &last
	}
	code := fastvuln.ExitClean
	if rep.Database.Status != localdb.Fresh {
		code = fastvuln.ExitNoAnswer
	}
	if *jsonOut {
		writeJSON(stdout, out)
		return code
	}
	now := time.Now()
	ago := func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return fmt.Sprintf("%s ago (%s)", now.Sub(*t).Round(time.Second), t.Local().Format(time.DateTime))
	}
	fmt.Fprintf(stdout, "database   %s\n", out.Dir)
	fmt.Fprintf(stdout, "status     %s (max age %s)\n", rep.Database.Status, *maxAge)
	if st != nil {
		fmt.Fprintf(stdout, "origin     %s, shards %s\n", st.Origin, strings.Join(st.Shards, ","))
		fmt.Fprintf(stdout, "data       verified by the publisher %s\n", ago(rep.Database.VerifiedAt))
		fmt.Fprintf(stdout, "local      last reached the stream %s\n", ago(rep.Database.CheckedAt))
	}
	if rep.Database.FailedAt != nil {
		fmt.Fprintf(stdout, "failing    since %s: %s\n", ago(rep.Database.FailedAt), rep.Database.LastError)
	}
	if out.LastSync != nil {
		what := out.LastSync.Outcome
		if what == "" {
			what = "failed"
		}
		fmt.Fprintf(stdout, "last sync  %s by %s, %s, %.1f ms\n", ago(&out.LastSync.At), out.LastSync.Trigger, what, float64(out.LastSync.DurationUs)/1000)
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
	evs, bad, err := events.Read(db.LogDir(), time.Now().Add(-*since))
	if err != nil {
		fmt.Fprintf(stderr, "stats: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	if bad > 0 {
		fmt.Fprintf(stderr, "stats: skipped %d lines of another format version, or torn\n", bad)
	}
	if *raw {
		for _, ev := range evs {
			writeJSONLine(stdout, exported(ev))
		}
		return fastvuln.ExitClean
	}
	sum := summarize(evs, *since)
	sum.SkippedLines = bad
	if *jsonOut {
		writeJSON(stdout, sum)
		return fastvuln.ExitClean
	}
	writeStats(stdout, sum)
	return fastvuln.ExitClean
}

// Summary is `stats --json`.
type Summary struct {
	// FormatVersion is the version of the lines summarised; SkippedLines
	// counts those of another version, or torn, left out.
	FormatVersion int            `json:"format_version"`
	SkippedLines  int            `json:"skipped_lines"`
	SinceSeconds  int64          `json:"since_seconds"`
	Syncs         []SyncStats    `json:"syncs"`
	Checks        []CheckStats   `json:"checks"`
	Advisories    map[string]int `json:"advisories,omitempty"` // finding id -> checks it appeared in
	// Process is the whole process per kind of command; Phases are where
	// the time went inside the commands that recorded their phases.
	Process []ProcessStats `json:"process"`
	Phases  []PhaseStats   `json:"phases"`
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
	Trigger      string         `json:"trigger"`
	Count        int            `json:"count"`
	Queries      int            `json:"queries"`
	Duration     Percentiles    `json:"duration_ms"`
	PerPackageUs float64        `json:"per_package_us"` // total check time (sync excluded) / packages
	SyncedInline int            `json:"synced_inline"`  // checks whose sync reached the network
	SyncUs       Percentiles    `json:"sync_us"`        // of those
	SyncFailed   int            `json:"sync_failed"`    // checks whose sync failed
	Exit         map[int]int    `json:"exit"`           // 0 clean, 1 findings, 2 no answer
	Findings     int            `json:"findings"`       // vulnerable results
	Malware      int            `json:"malware"`
	Severities   map[string]int `json:"severities,omitempty"`
	DataAge      Percentiles    `json:"data_age_seconds"` // how old the answers were
}

// Percentiles of a sample; zero when empty.
type Percentiles struct {
	P50 int64 `json:"p50"`
	P95 int64 `json:"p95"`
	Max int64 `json:"max"`
}

func percentiles(xs []int64) Percentiles {
	if len(xs) == 0 {
		return Percentiles{}
	}
	slices.Sort(xs)
	at := func(q float64) int64 { return xs[min(len(xs)-1, int(q*float64(len(xs))))] }
	return Percentiles{P50: at(0.5), P95: at(0.95), Max: xs[len(xs)-1]}
}

func summarize(evs []events.Event, since time.Duration) Summary {
	sum := Summary{FormatVersion: events.Version, SinceSeconds: int64(since / time.Second), Syncs: []SyncStats{}, Checks: []CheckStats{}}
	syncs := map[string]*SyncStats{}
	syncDur := map[string][]int64{}
	checks := map[string]*CheckStats{}
	type samples struct{ dur, sync, age []int64 }
	cs := map[string]*samples{}
	checkUs := map[string]int64{}
	for _, ev := range evs {
		if sy := syncOf(ev); sy != nil {
			ev := *sy
			s := syncs[ev.Trigger]
			if s == nil {
				s = &SyncStats{Trigger: ev.Trigger, Outcomes: map[string]int{}}
				syncs[ev.Trigger] = s
			}
			s.Count++
			outcome := ev.Outcome
			if outcome == "" {
				outcome = "failed"
			}
			s.Outcomes[outcome]++
			s.Bytes += ev.Bytes
			s.Files += ev.Files
			s.Reused += ev.Reused
			if outcome != string(fastvuln.SyncSkipped) {
				syncDur[ev.Trigger] = append(syncDur[ev.Trigger], ev.DurationUs)
			}
		}
		if ev.Kind == events.KindCheck {
			c := checks[ev.Trigger]
			if c == nil {
				c = &CheckStats{Trigger: ev.Trigger, Exit: map[int]int{}}
				checks[ev.Trigger] = c
				cs[ev.Trigger] = &samples{}
			}
			smp := cs[ev.Trigger]
			c.Count++
			c.Queries += ev.Queries
			smp.dur = append(smp.dur, ev.DurationUs)
			checkUs[ev.Trigger] += ev.DurationUs - ev.SyncUs
			if (ev.Error != "" || ev.ErrorCode != "") && ev.Database != "" {
				c.SyncFailed++
			} else if ev.Outcome != "" && ev.Outcome != string(fastvuln.SyncSkipped) {
				c.SyncedInline++
				smp.sync = append(smp.sync, ev.SyncUs)
			}
			if ev.Exit != nil {
				c.Exit[*ev.Exit]++
			}
			c.Findings += ev.Vulnerable
			c.Malware += ev.Malware
			for k, n := range ev.Severities {
				if c.Severities == nil {
					c.Severities = map[string]int{}
				}
				c.Severities[k] += n
			}
			if ev.AgeSeconds != nil {
				smp.age = append(smp.age, *ev.AgeSeconds)
			}
			for _, id := range ev.Advisories {
				if sum.Advisories == nil {
					sum.Advisories = map[string]int{}
				}
				sum.Advisories[id]++
			}
		}
	}
	for t, s := range syncs {
		s.Duration = percentiles(syncDur[t])
		sum.Syncs = append(sum.Syncs, *s)
	}
	for t, c := range checks {
		smp := cs[t]
		c.Duration, c.SyncUs, c.DataAge = percentiles(smp.dur), percentiles(smp.sync), percentiles(smp.age)
		if c.Queries > 0 {
			c.PerPackageUs = float64(checkUs[t]) / float64(c.Queries)
		}
		sum.Checks = append(sum.Checks, *c)
	}
	sum.Process, sum.Phases = processStats(evs), phaseStats(evs)
	sort.Slice(sum.Syncs, func(i, j int) bool { return sum.Syncs[i].Trigger < sum.Syncs[j].Trigger })
	sort.Slice(sum.Checks, func(i, j int) bool { return sum.Checks[i].Trigger < sum.Checks[j].Trigger })
	return sum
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
	if len(s.Syncs) == 0 && len(s.Checks) == 0 {
		fmt.Fprintln(w, "no events")
		return
	}
	if len(s.Syncs) > 0 {
		fmt.Fprintln(w, "\nsyncs        count  skipped unchanged verified installed failed  files reused  downloaded  p50 ms  p95 ms  max ms")
		for _, x := range s.Syncs {
			o := x.Outcomes
			fmt.Fprintf(w, "%-12s %5d  %7d %9d %8d %9d %6d  %5d %6d  %10s  %6.1f  %6.1f  %6.1f\n", x.Trigger, x.Count,
				o["skipped"], o["unchanged"], o["verified"], o["installed"], o["failed"], x.Files, x.Reused, byteSize(x.Bytes),
				ms(x.Duration.P50), ms(x.Duration.P95), ms(x.Duration.Max))
		}
	}
	if len(s.Checks) > 0 {
		fmt.Fprintln(w, "\nchecks       count  packages  p50 ms  p95 ms  µs/pkg  synced (p95 ms)  sync failed  exit 0/1/2  data age p95")
		for _, x := range s.Checks {
			fmt.Fprintf(w, "%-12s %5d  %8d  %6.1f  %6.1f  %6.1f  %6d (%6.0f)  %11d  %3d/%d/%d  %s\n", x.Trigger, x.Count, x.Queries,
				ms(x.Duration.P50), ms(x.Duration.P95), x.PerPackageUs, x.SyncedInline, ms(x.SyncUs.P95), x.SyncFailed,
				x.Exit[0], x.Exit[1], x.Exit[2], (time.Duration(x.DataAge.P95) * time.Second).String())
		}
	}
	writeProcess(w, s.Process)
	writePhases(w, s.Phases)
	if len(s.Advisories) > 0 {
		ids := make([]string, 0, len(s.Advisories))
		for id := range s.Advisories {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool {
			if s.Advisories[ids[i]] != s.Advisories[ids[j]] {
				return s.Advisories[ids[i]] > s.Advisories[ids[j]]
			}
			return ids[i] < ids[j]
		})
		fmt.Fprintln(w, "\nfindings (checks they appeared in)")
		for _, id := range ids[:min(len(ids), 10)] {
			fmt.Fprintf(w, "  %-28s %d\n", id, s.Advisories[id])
		}
	}
}

// syncOf is the sync ev tells of: a sync line, or the sync a check ran
// first (check --sync, its refresh phase), as a sync line would have it;
// nil for neither. One process writes one line, so a sync is counted once
// whichever line holds it.
func syncOf(ev events.Event) *events.Event {
	switch {
	case ev.Kind == events.KindSync:
		return &ev
	case ev.Kind == events.KindCheck && ev.Database != "" && (ev.Outcome != "" || ev.ErrorCode != "" || ev.Error != ""):
		return &events.Event{
			V: ev.V, Kind: events.KindSync, At: ev.At, Trigger: ev.Trigger, DurationUs: ev.SyncUs,
			Outcome: ev.Outcome, Error: ev.Error, ErrorCode: ev.ErrorCode, TraceID: ev.TraceID, SpanID: ev.SpanID,
		}
	}
	return nil
}

func processStats(evs []events.Event) []ProcessStats {
	type samples struct{ wall, cmd, cpu, rss []int64 }
	by := map[string]*ProcessStats{}
	smp := map[string]*samples{}
	var kinds []string
	for _, ev := range evs {
		p := by[ev.Kind]
		if p == nil {
			p = &ProcessStats{Kind: ev.Kind}
			by[ev.Kind], smp[ev.Kind] = p, &samples{}
			kinds = append(kinds, ev.Kind)
		}
		x := smp[ev.Kind]
		p.Count++
		if ev.ErrorCode != "" && (ev.Kind == events.KindSync || ev.Database == "") {
			p.Failed++
		}
		x.wall = append(x.wall, ev.ProcessUs)
		x.cmd = append(x.cmd, ev.DurationUs)
		if ev.CPUUserUs+ev.CPUSysUs > 0 {
			x.cpu = append(x.cpu, ev.CPUUserUs+ev.CPUSysUs)
		}
		if ev.MaxRSSKB > 0 {
			x.rss = append(x.rss, ev.MaxRSSKB)
		}
	}
	sort.Strings(kinds)
	out := make([]ProcessStats, 0, len(kinds))
	for _, k := range kinds {
		p, x := by[k], smp[k]
		p.Wall, p.Command, p.CPU, p.MaxRSSKB = percentiles(x.wall), percentiles(x.cmd), percentiles(x.cpu), percentiles(x.rss)
		out = append(out, *p)
	}
	return out
}

// phaseStats groups spans by kind and name, in the order names first
// appear, so the table reads as the tree of a typical command.
func phaseStats(evs []events.Event) []PhaseStats {
	type acc struct {
		PhaseStats
		durs  []int64
		total int64
	}
	var order []*acc
	by := map[[2]string]*acc{}
	totals := map[string]int64{} // command time of the commands with phases
	for _, ev := range evs {
		if len(ev.Spans) == 0 {
			continue
		}
		totals[ev.Kind] += ev.DurationUs
		depth := make([]int, len(ev.Spans))
		for i, sp := range ev.Spans {
			if p := sp.Parent; p >= 0 && p < i {
				depth[i] = depth[p] + 1
			}
			k := [2]string{ev.Kind, string(sp.Name)}
			a := by[k]
			if a == nil {
				a = &acc{PhaseStats: PhaseStats{Kind: ev.Kind, Name: string(sp.Name), Depth: depth[i]}}
				by[k] = a
				order = append(order, a)
			}
			a.Count++
			a.durs = append(a.durs, sp.DurUs)
			a.total += sp.DurUs
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return order[i].Kind < order[j].Kind })
	out := make([]PhaseStats, 0, len(order))
	for _, a := range order {
		a.Duration = percentiles(a.durs)
		if t := totals[a.Kind]; t > 0 {
			a.Share = float64(a.total) / float64(t)
		}
		out = append(out, a.PhaseStats)
	}
	return out
}

func writeProcess(w io.Writer, ps []ProcessStats) {
	if len(ps) == 0 {
		return
	}
	fmt.Fprintln(w, "\nprocess      count  failed  p50 ms  p95 ms  max ms  command p50 ms  cpu p50 ms  rss p95 MB")
	for _, p := range ps {
		fmt.Fprintf(w, "%-12s %5d  %6d  %6.2f  %6.2f  %6.2f  %14.3f  %10.2f  %10.1f\n", p.Kind, p.Count, p.Failed,
			ms(p.Wall.P50), ms(p.Wall.P95), ms(p.Wall.Max), ms(p.Command.P50), ms(p.CPU.P50), float64(p.MaxRSSKB.P95)/1024)
	}
}

func writePhases(w io.Writer, ps []PhaseStats) {
	kind := ""
	for _, p := range ps {
		if p.Kind != kind {
			kind = p.Kind
			fmt.Fprintf(w, "\nphases of %-18s count  p50 ms  p95 ms  max ms  share\n", kind)
		}
		name := strings.Repeat("  ", p.Depth) + p.Name
		fmt.Fprintf(w, "  %-26s %5d  %6.3f  %6.3f  %6.3f  %4.0f%%\n", name, p.Count,
			ms(p.Duration.P50), ms(p.Duration.P95), ms(p.Duration.Max), 100*p.Share)
	}
}

func writeJSONLine(w io.Writer, v any) {
	_ = json.NewEncoder(w).Encode(v)
}

func ms(us int64) float64 { return float64(us) / 1000 }
