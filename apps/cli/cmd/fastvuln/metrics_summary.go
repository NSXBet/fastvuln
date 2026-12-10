package main

import (
	"math/bits"
	"slices"
	"sort"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// histogram stores nonnegative measurements without retaining samples.
// Values below 128 are exact. Larger buckets keep six bits after the
// leading bit, so the lower bound is less than 1/64 below the real value.
type histogram struct {
	buckets []uint64
	count   uint64
	maximum int64
}

func (h *histogram) add(x int64) {
	x = max(0, x)
	shift := max(0, bits.Len64(uint64(x))-7)
	i := 64*shift + int(x>>shift)
	if i >= len(h.buckets) {
		h.buckets = slices.Grow(h.buckets, i+1-len(h.buckets))[:i+1]
	}
	h.buckets[i]++
	h.count++
	h.maximum = max(h.maximum, x)
}

func (h *histogram) percentiles() Percentiles {
	if h.count == 0 {
		return Percentiles{}
	}
	// Preserve the previous zero-based ranks floor(n/2) and floor(0.95*n).
	p50 := h.count / 2
	p95 := h.count - h.count/20
	if h.count%20 != 0 {
		p95--
	}
	var out Percentiles
	out.Max = h.maximum
	var seen uint64
	found50 := false
	for i, n := range h.buckets {
		seen += n
		if seen <= p50 {
			continue
		}
		value := int64(i)
		if i >= 128 {
			value = int64(64+i%64) << (i/64 - 1)
		}
		if !found50 {
			out.P50, found50 = value, true
		}
		if seen > p95 {
			out.P95 = value
			break
		}
	}
	return out
}

type syncStatsAcc struct {
	SyncStats
	duration histogram
}

type checkStatsAcc struct {
	CheckStats
	duration, sync, age histogram
	checkUs             int64
}

type processStatsAcc struct {
	ProcessStats
	wall, cmd, cpu, rss histogram
}

type phaseStatsAcc struct {
	PhaseStats
	duration histogram
	total    int64
}

// statsAccumulator bounds both the number of groups (closed dimensions)
// and the storage per group (histograms), including for edited log files.
type statsAccumulator struct {
	syncs      map[string]*syncStatsAcc
	checks     map[string]*checkStatsAcc
	processes  map[string]*processStatsAcc
	phases     map[[2]string]*phaseStatsAcc
	phaseOrder []*phaseStatsAcc
	phaseTotal map[string]int64
}

func newStatsAccumulator() *statsAccumulator {
	return &statsAccumulator{
		syncs: map[string]*syncStatsAcc{}, checks: map[string]*checkStatsAcc{},
		processes: map[string]*processStatsAcc{}, phases: map[[2]string]*phaseStatsAcc{}, phaseTotal: map[string]int64{},
	}
}

func (a *statsAccumulator) add(ev events.Event) {
	ev.Trigger = logTrigger(ev.Trigger)
	if sy := syncOf(ev); sy != nil {
		s := a.syncs[ev.Trigger]
		if s == nil {
			s = &syncStatsAcc{SyncStats: SyncStats{Trigger: ev.Trigger, Outcomes: map[string]int{}}}
			a.syncs[ev.Trigger] = s
		}
		s.Count++
		s.Outcomes[statsOutcome(sy.Outcome)]++
		s.Bytes += sy.Bytes
		s.Files += sy.Files
		s.Reused += sy.Reused
		if sy.Outcome != string(fastvuln.SyncSkipped) {
			s.duration.add(sy.DurationUs)
		}
	}
	if ev.Kind == events.KindCheck {
		c := a.checks[ev.Trigger]
		if c == nil {
			c = &checkStatsAcc{CheckStats: CheckStats{Trigger: ev.Trigger, Exit: map[int]int{}}}
			a.checks[ev.Trigger] = c
		}
		c.Count++
		c.Queries += ev.Queries
		c.duration.add(ev.DurationUs)
		c.checkUs += ev.DurationUs - ev.SyncUs
		if ev.SyncAttempt && ev.Outcome == "" {
			c.SyncFailed++
		} else if ev.SyncAttempt && ev.Outcome != string(fastvuln.SyncSkipped) {
			c.SyncedInline++
			c.sync.add(ev.SyncUs)
		}
		if ev.Exit != nil {
			exit := *ev.Exit
			if exit < -1 || exit > 255 {
				exit = 256 // raw records retain the actual platform exit value
			}
			c.Exit[exit]++
		}
		if ev.Proxy.Valid() {
			if c.ProxyVerdicts == nil {
				c.ProxyVerdicts = make(map[events.ProxyVerdict]int)
			}
			c.ProxyVerdicts[ev.Proxy]++
		}
		c.Findings += ev.Vulnerable
		c.Malware += ev.Malware
		for k, n := range ev.Severities {
			if c.Severities == nil {
				c.Severities = map[string]int{}
			}
			c.Severities[statsSeverity(k)] += n
		}
		if ev.AgeSeconds != nil {
			c.age.add(*ev.AgeSeconds)
		}
	}
	if ev.Kind != events.KindCheck && ev.Kind != events.KindSync {
		ev.Kind = "other"
	}
	a.addProcess(ev)
	a.addPhases(ev)
}

func (a *statsAccumulator) addProcess(ev events.Event) {
	p := a.processes[ev.Kind]
	if p == nil {
		p = &processStatsAcc{ProcessStats: ProcessStats{Kind: ev.Kind}}
		a.processes[ev.Kind] = p
	}
	p.Count++
	if ev.ErrorCode != "" && (ev.Kind == events.KindSync || ev.Database == "") {
		p.Failed++
	}
	p.wall.add(ev.ProcessUs)
	p.cmd.add(ev.DurationUs)
	if cpu := ev.CPUUserUs + ev.CPUSysUs; cpu > 0 {
		p.cpu.add(cpu)
	}
	if ev.MaxRSSKB > 0 {
		p.rss.add(ev.MaxRSSKB)
	}
}

// Keep each group's first appearance so the table still reads as a tree.
func (a *statsAccumulator) addPhases(ev events.Event) {
	if len(ev.Spans) == 0 {
		return
	}
	a.phaseTotal[ev.Kind] += ev.DurationUs
	var depth [events.MaxSpans]int
	for i, sp := range ev.Spans[:min(len(ev.Spans), events.MaxSpans)] {
		if p := sp.Parent; p >= 0 && p < i {
			depth[i] = depth[p] + 1
		}
		name := statsPhase(sp.Name)
		k := [2]string{ev.Kind, name}
		phase := a.phases[k]
		if phase == nil {
			phase = &phaseStatsAcc{PhaseStats: PhaseStats{Kind: ev.Kind, Name: name, Depth: depth[i]}}
			a.phases[k] = phase
			a.phaseOrder = append(a.phaseOrder, phase)
		}
		phase.Count++
		phase.duration.add(sp.DurUs)
		phase.total += sp.DurUs
	}
}

func (a *statsAccumulator) summary(since time.Duration, bad int) Summary {
	sum := Summary{
		FormatVersion: events.Version, SinceSeconds: int64(since / time.Second), SkippedLines: bad,
		Syncs: make([]SyncStats, 0, len(a.syncs)), Checks: make([]CheckStats, 0, len(a.checks)),
		Process: make([]ProcessStats, 0, len(a.processes)), Phases: make([]PhaseStats, 0, len(a.phases)),
	}
	for _, s := range a.syncs {
		s.Duration = s.duration.percentiles()
		sum.Syncs = append(sum.Syncs, s.SyncStats)
	}
	for _, c := range a.checks {
		c.Duration, c.SyncUs, c.DataAge = c.duration.percentiles(), c.sync.percentiles(), c.age.percentiles()
		if c.Queries > 0 {
			c.PerPackageUs = float64(c.checkUs) / float64(c.Queries)
		}
		sum.Checks = append(sum.Checks, c.CheckStats)
	}
	for _, p := range a.processes {
		p.Wall, p.Command, p.CPU, p.MaxRSSKB = p.wall.percentiles(), p.cmd.percentiles(), p.cpu.percentiles(), p.rss.percentiles()
		sum.Process = append(sum.Process, p.ProcessStats)
	}
	for _, p := range a.phaseOrder {
		p.Duration = p.duration.percentiles()
		if t := a.phaseTotal[p.Kind]; t > 0 {
			p.Share = float64(p.total) / float64(t)
		}
		sum.Phases = append(sum.Phases, p.PhaseStats)
	}
	sort.Slice(sum.Syncs, func(i, j int) bool { return sum.Syncs[i].Trigger < sum.Syncs[j].Trigger })
	sort.Slice(sum.Checks, func(i, j int) bool { return sum.Checks[i].Trigger < sum.Checks[j].Trigger })
	sort.Slice(sum.Process, func(i, j int) bool { return sum.Process[i].Kind < sum.Process[j].Kind })
	sort.SliceStable(sum.Phases, func(i, j int) bool { return sum.Phases[i].Kind < sum.Phases[j].Kind })
	return sum
}

func statsOutcome(outcome string) string {
	switch fastvuln.SyncOutcome(outcome) {
	case fastvuln.SyncSkipped, fastvuln.SyncUnchanged, fastvuln.SyncVerified, fastvuln.SyncInstalled:
		return outcome
	case "":
		return "failed"
	default:
		return "other"
	}
}

func statsSeverity(severity string) string {
	switch severity {
	case "unknown", "low", "medium", "high", "critical", "malware":
		return severity
	default:
		return "other"
	}
}

func statsPhase(name events.Name) string {
	switch name {
	case events.SpanFlags, events.SpanDBLocate, events.SpanRefresh, events.SpanLockfileParse,
		events.SpanCheck, events.SpanDBOpen, events.SpanCheckLookup, events.SpanDBClose, events.SpanReportRender:
		return string(name)
	default:
		return "other"
	}
}
