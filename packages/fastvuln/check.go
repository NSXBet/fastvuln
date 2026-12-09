package fastvuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// SchemaVersion is the default JSON report version.
const SchemaVersion = 1

// PolicySchemaVersion includes exception audit fields in the JSON report.
const PolicySchemaVersion = 2

// DefaultMaxAge is how long a database stays fresh after the publisher last
// confirmed it current, when CheckOptions.MaxAge is zero.
const DefaultMaxAge = 2 * time.Hour

// Exit codes of the CLI's check and scan, and of Report.ExitCode.
const (
	ExitClean    = 0 // every query answered, nothing found
	ExitFindings = 1 // at least one vulnerable or malicious package
	ExitNoAnswer = 2 // no finding, but the database is missing, stale or lacks a queried ecosystem, a lockfile is unreadable, or (strict) a query is unknown or an entry skipped
)

// Verdict is the answer to one Query, as the report writes it.
type Verdict string

// Verdicts, in Result.Verdict.
const (
	VerdictVulnerable    Verdict = "vulnerable"
	VerdictNotVulnerable Verdict = "not_vulnerable"
	VerdictUnknown       Verdict = "unknown"
)

// Reason says why a verdict is unknown.
type Reason string

// Reasons for an unknown verdict, in Result.Reason.
const (
	ReasonUnsupportedEcosystem Reason = "unsupported_ecosystem" // no version comparator for the ecosystem
	ReasonUnparseableVersion   Reason = "unparseable_version"   // the queried version does not parse
	ReasonUnevaluableRange     Reason = "unevaluable_range"     // an advisory's range cannot be compared to the version
	ReasonNoDatabase           Reason = "no_database"           // the local database lacks the ecosystem, or does not exist
)

// SkipReason says why a scan could not check an entry.
type SkipReason string

// Reasons in Skip.Reason.
const (
	SkipNotPinned  SkipReason = "not_pinned" // a requirement that is a range (flask>=2.0), not a version
	SkipNoVersion  SkipReason = "no_version" // an entry without a version
	SkipUnreadable SkipReason = "unreadable" // a lockfile or directory that could not be read or parsed
)

// Skip is something a scan found but could not check, in Report.Skipped.
type Skip struct {
	Source string     `json:"source"`          // lockfile or directory, relative to the scanned root, with forward slashes
	Entry  string     `json:"entry,omitempty"` // the entry as written, e.g. flask>=2.0
	Reason SkipReason `json:"reason"`
	Detail string     `json:"detail,omitempty"` // the error, for unreadable
}

func (s Skip) String() string {
	what := s.Source
	if s.Entry != "" {
		what += ": " + s.Entry
	}
	why := strings.ReplaceAll(string(s.Reason), "_", " ")
	if s.Detail != "" {
		why += ": " + s.Detail
	}
	return what + " (" + why + ")"
}

// Query is one package version to check.
type Query struct {
	Ecosystem string `json:"ecosystem"` // OSV ecosystem name: "npm", "PyPI", "Go", …
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// CheckOptions configures Check.
type CheckOptions struct {
	// MaxAge is how long after the publisher last confirmed the database
	// current it still counts as fresh; zero means DefaultMaxAge.
	MaxAge time.Duration
	// Strict makes an unknown verdict an ExitNoAnswer.
	Strict bool
	// PolicyRoot starts project policy discovery at a directory or lockfile.
	// Empty uses the working directory.
	PolicyRoot string
	// AdditionalPolicyRoots are other targets in the same check. Project
	// policy applies only when every target resolves to the same policy path.
	AdditionalPolicyRoots []string
	// PolicyFile replaces the project and user policies with one required file.
	PolicyFile string
	// NoProjectPolicy disables project discovery, keeping any user policy.
	NoProjectPolicy bool
	// SchemaVersion selects the JSON report version. Zero uses SchemaVersion.
	// Policy applies regardless of report version.
	SchemaVersion int
}

// Report is the answer to a Check.
type Report struct {
	SchemaVersion int      `json:"schema_version"`
	Database      Database `json:"database"`
	Results       []Result `json:"results"`
	Summary       Summary  `json:"summary"`
	// Strict is CheckOptions.Strict: an unknown verdict or a skipped entry
	// counts as no answer in ExitCode. It travels with the report, so a
	// decoded report gives the same exit code.
	Strict bool `json:"strict,omitempty"`
	// Skipped lists what a scan found but could not check. Check leaves it
	// empty; a caller that extracted the queries (fastvuln scan, the
	// lockfile package) fills it in.
	Skipped []Skip `json:"skipped,omitempty"`
	// Sync says what a sync run just before the check did. Check leaves it
	// nil; a caller that refreshed first (fastvuln check --sync) fills it in.
	Sync *SyncReport `json:"sync,omitempty"`
	// Suppressed and ExpiredPolicy are available to Go callers in every
	// version, but only serialized to JSON in schema v2.
	Suppressed    []SuppressedFinding `json:"suppressed,omitempty"`
	ExpiredPolicy []PolicyException   `json:"expired_policy,omitempty"`
}

// SuppressedFinding is a matched advisory accepted by an active exception.
type SuppressedFinding struct {
	Query     Query           `json:"query"`
	Finding   Finding         `json:"finding"`
	Exception PolicyException `json:"exception"`
}

// MarshalJSON preserves the closed v1 contract even when policy is applied.
func (r Report) MarshalJSON() ([]byte, error) {
	type wire Report
	if r.SchemaVersion != PolicySchemaVersion {
		r.Suppressed = nil
		r.ExpiredPolicy = nil
		r.Summary.Suppressed = 0
	}
	return json.Marshal(wire(r))
}

// SyncReport is what a sync run before a check did, in Report.Sync.
type SyncReport struct {
	Outcome    SyncOutcome `json:"outcome,omitempty"` // empty when it failed
	Error      string      `json:"error,omitempty"`   // the check then answered from the database already installed
	DurationMs int64       `json:"duration_ms"`
}

// Database describes the database a Report was answered from.
type Database struct {
	Status     localdb.Freshness `json:"status"` // fresh, stale or missing
	Source     string            `json:"source,omitempty"`
	BuiltAt    *time.Time        `json:"built_at,omitempty"`
	VerifiedAt *time.Time        `json:"verified_at,omitempty"`
	AgeSeconds *int64            `json:"age_seconds,omitempty"`
	// CheckedAt is the local clock: when a sync on this machine last reached
	// the origin. Freshness is VerifiedAt, the publisher's.
	CheckedAt     *time.Time `json:"checked_at,omitempty"`
	FailedAt      *time.Time `json:"failed_at,omitempty"` // set while the last sync failed
	LastError     string     `json:"last_error,omitempty"`
	MaxAgeSeconds int64      `json:"max_age_seconds"`
}

// Result answers one Query.
type Result struct {
	Ecosystem string    `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Verdict   Verdict   `json:"verdict"`
	Reason    Reason    `json:"reason,omitempty"` // why unknown
	Findings  []Finding `json:"findings,omitempty"`
}

// Finding is one issue covering a queried version: the advisories that name
// each other, grouped. IDs[0] is the worst member's id.
type Finding struct {
	IDs      []string        `json:"ids"`
	Kind     vulndb.Kind     `json:"kind"`
	Severity vulndb.Severity `json:"severity"`
	Aliases  []string        `json:"aliases,omitempty"`
}

// Summary counts a Report's results.
type Summary struct {
	Queries    int `json:"queries"`
	Vulnerable int `json:"vulnerable"`
	Malware    int `json:"malware"` // vulnerable results with a malware finding
	Unknown    int `json:"unknown"`
	Suppressed int `json:"suppressed,omitempty"` // individual advisories, not query results
}

// ExitCode is the CLI exit code for the report. A finding wins over
// everything: it is actionable even from a stale database. Then no answer:
// a database that is not fresh, a query whose ecosystem the database does
// not hold (ReasonNoDatabase: a Go module checked against an npm-only
// database was never looked at), a lockfile that could not be read, and,
// under Strict, any other unknown verdict or any skipped entry. Those other
// unknowns (an ecosystem fastvuln does not support, an unparseable version)
// are otherwise clean.
func (r *Report) ExitCode() int {
	switch {
	case r.Summary.Vulnerable > 0:
		return ExitFindings
	case r.Database.Status != localdb.Fresh:
		return ExitNoAnswer
	case slices.ContainsFunc(r.Results, func(res Result) bool { return res.Reason == ReasonNoDatabase }):
		return ExitNoAnswer
	case slices.ContainsFunc(r.Skipped, func(s Skip) bool { return s.Reason == SkipUnreadable }):
		return ExitNoAnswer
	case r.Strict && (r.Summary.Unknown > 0 || len(r.Skipped) > 0):
		return ExitNoAnswer
	}
	return ExitClean
}

// Check answers queries from the local database. A missing database is not
// an error: every query is unknown with ReasonNoDatabase, and the report's
// database status is missing. Only the ecosystems the queries name are
// mapped. An events.Recorder in ctx (events.WithRecorder) receives the
// phases: check, and inside it db.open, check.lookup and db.close.
func (db *DB) Check(ctx context.Context, queries []Query, opts CheckOptions) (*Report, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rec := events.FromContext(ctx)
	whole := rec.Start(events.SpanCheck)
	defer rec.End(whole)
	need := map[string]bool{}
	for _, q := range queries {
		need[q.Ecosystem] = true
	}
	sp := rec.Start(events.SpanDBOpen)
	c, err := db.newChecker(opts, func(shard string) bool { return need[shard] })
	if err != nil {
		rec.End(sp)
		return nil, err
	}
	rec.Set(sp, events.Int(events.AttrEcosystems, len(c.loaded)))
	rec.End(sp)
	sp = rec.Start(events.SpanCheckLookup)
	rep := c.Check(queries)
	rec.Set(sp, events.Int(events.AttrQueries, rep.Summary.Queries), events.Int(events.AttrVulnerable, rep.Summary.Vulnerable), events.Int(events.AttrUnknown, rep.Summary.Unknown))
	rec.End(sp)
	if v, ok := events.ValueOf(string(rep.Database.Status)); ok {
		rec.Set(whole, events.Enum(events.AttrStatus, v))
	}
	sp = rec.Start(events.SpanDBClose)
	_ = c.Close()
	rec.End(sp)
	return rep, nil
}

// Checker answers many checks from one snapshot of the database, kept open
// (memory-mapped): for a caller that asks package by package, such as an
// install hook through fastvuln check --serve. A Sync meanwhile does not
// disturb it; a new Checker sees the new database. Safe for concurrent use,
// except Close.
// Close it when done.
type Checker struct {
	db            *DB
	strict        bool
	maxAge        time.Duration
	st            *localdb.State // nil when no database is installed
	engine        *vulndb.Engine // nil when no shard is mapped
	loaded        map[string]bool
	policy        []PolicyException
	policyDay     atomic.Int64
	schemaVersion int
}

// NewChecker opens the installed database for checks, every ecosystem it
// holds. A missing database is not an error: the Checker answers every
// query unknown with ReasonNoDatabase, as Check does.
func (db *DB) NewChecker(opts CheckOptions) (*Checker, error) {
	return db.newChecker(opts, func(string) bool { return true })
}

func (db *DB) newChecker(opts CheckOptions, want func(shard string) bool) (*Checker, error) {
	maxAge := opts.MaxAge
	if maxAge == 0 {
		maxAge = DefaultMaxAge
	}
	version := opts.SchemaVersion
	switch version {
	case 0:
		version = SchemaVersion
	case SchemaVersion, PolicySchemaVersion:
	default:
		return nil, fmt.Errorf("unsupported report schema version %d", version)
	}
	now := db.now()
	policy, err := (PolicyOptions{Root: opts.PolicyRoot, File: opts.PolicyFile, NoProject: opts.NoProjectPolicy}).load(now, opts.AdditionalPolicyRoots)
	if err != nil {
		return nil, err
	}
	c := &Checker{
		db: db, strict: opts.Strict, maxAge: maxAge, loaded: map[string]bool{},
		policy: policy, schemaVersion: version,
	}
	c.policyDay.Store(utcDay(now))
	// State and files from one directory: a Sync between reading the state
	// and opening the files must not pair one bundle's freshness with
	// another's data.
	snap, err := db.local.Snapshot()
	switch {
	case errors.Is(err, localdb.ErrMissing):
		return c, nil
	case err != nil:
		return nil, err
	}
	c.st = snap.State
	var ecosystems []string
	for _, s := range snap.State.Shards {
		if want(s) {
			ecosystems = append(ecosystems, s)
		}
	}
	if len(ecosystems) == 0 {
		return c, nil
	}
	sort.Strings(ecosystems)
	if c.engine, err = snap.Engine(ecosystems, db.logger); err != nil {
		return nil, err
	}
	for _, s := range ecosystems {
		c.loaded[s] = true
	}
	return c, nil
}

// Close unmaps the database.
func (c *Checker) Close() error {
	if c.engine == nil {
		return nil
	}
	return c.engine.Close()
}

// Check answers queries using freshness and exception expiry at the call.
func (c *Checker) Check(queries []Query) *Report {
	now := c.db.now()
	rep := &Report{
		SchemaVersion: c.schemaVersion,
		Database:      Database{Status: localdb.Missing, MaxAgeSeconds: int64(c.maxAge / time.Second)},
		Results:       make([]Result, 0, len(queries)),
		Strict:        c.strict,
	}
	if st := c.st; st != nil {
		status, age := st.Freshness(now, c.maxAge)
		secs := int64(age / time.Second)
		builtAt, verifiedAt := st.BuiltAt, st.VerifiedAt
		rep.Database = Database{Status: status, Source: st.Source, BuiltAt: &builtAt, MaxAgeSeconds: rep.Database.MaxAgeSeconds}
		if !verifiedAt.IsZero() {
			rep.Database.VerifiedAt, rep.Database.AgeSeconds = &verifiedAt, &secs
		}
		if checkedAt := st.CheckedAt; !checkedAt.IsZero() {
			rep.Database.CheckedAt = &checkedAt
		}
		if failedAt := st.FailedAt; !failedAt.IsZero() {
			rep.Database.FailedAt, rep.Database.LastError = &failedAt, st.LastError
		}
	}
	var today string
	if len(c.policy) != 0 {
		today = c.policyDate(now)
		for _, e := range c.policy {
			if e.Expires <= today {
				rep.ExpiredPolicy = append(rep.ExpiredPolicy, e)
			}
		}
	}
	for _, q := range queries {
		r := Result{Ecosystem: q.Ecosystem, Name: q.Name, Version: q.Version, Verdict: VerdictUnknown}
		switch {
		case !vulndb.SupportedEcosystem(q.Ecosystem):
			r.Reason = ReasonUnsupportedEcosystem
		case !c.loaded[q.Ecosystem]:
			r.Reason = ReasonNoDatabase
		default:
			v, matches, uncertain := c.engine.LookupWithUncertainty(q.Ecosystem, q.Name, q.Version)
			r.Verdict = Verdict(v.String())
			switch v {
			case vulndb.VerdictVulnerable:
				matches = c.applyPolicy(rep, today, q, matches)
				if len(matches) == 0 {
					r.Verdict = VerdictNotVulnerable
					if uncertain {
						r.Verdict, r.Reason = VerdictUnknown, ReasonUnevaluableRange
					}
					break
				}
				r.Findings = GroupFindings(matches)
			case vulndb.VerdictUnknown:
				if vulndb.ValidVersion(q.Ecosystem, q.Version) {
					r.Reason = ReasonUnevaluableRange
				} else {
					r.Reason = ReasonUnparseableVersion
				}
			}
		}
		rep.Results = append(rep.Results, r)
	}
	rep.Summary = summarize(rep.Results)
	rep.Summary.Suppressed = len(rep.Suppressed)
	return rep
}

func utcDay(now time.Time) int64 { return now.UTC().Truncate(24 * time.Hour).Unix() }

func (c *Checker) policyDate(now time.Time) string {
	day := utcDay(now)
	// A wall-clock rollback must not reactivate a previously expired exception.
	seen := c.policyDay.Load()
	for day > seen && !c.policyDay.CompareAndSwap(seen, day) {
		seen = c.policyDay.Load()
	}
	return time.Unix(max(day, seen), 0).UTC().Format(time.DateOnly)
}

func (c *Checker) applyPolicy(rep *Report, today string, q Query, matches []vulndb.Match) []vulndb.Match {
	if len(c.policy) == 0 {
		return matches
	}
	// An alias is not consent to suppress another advisory, even if it
	// would normally share the same finding.
	active := matches[:0]
	for _, m := range matches {
		i := slices.IndexFunc(c.policy, func(e PolicyException) bool {
			return e.Expires > today && e.matches(q, m)
		})
		if i < 0 {
			active = append(active, m)
			continue
		}
		rep.Suppressed = append(rep.Suppressed, SuppressedFinding{
			Query: q,
			Finding: Finding{
				IDs: []string{m.ID}, Kind: m.Kind, Severity: m.Severity, Aliases: slices.Clone(m.Aliases),
			},
			Exception: c.policy[i],
		})
	}
	return active
}

func summarize(results []Result) Summary {
	s := Summary{Queries: len(results)}
	for _, r := range results {
		switch r.Verdict {
		case VerdictVulnerable:
			s.Vulnerable++
			for _, f := range r.Findings {
				if f.Kind == vulndb.KindMalware {
					s.Malware++
					break
				}
			}
		case VerdictUnknown:
			s.Unknown++
		}
	}
	return s
}

// GroupFindings merges matches that name each other (an id of one is an id
// or alias of another) into one Finding. Ranges are never merged: grouping
// happens after matching. A group keeps every id, the worst kind (malware
// over vuln: grouping must never hide malware) and the worst severity.
// Findings come malware first, then by severity.
func GroupFindings(matches []vulndb.Match) []Finding {
	parent := make([]int, len(matches))
	for i := range parent {
		parent[i] = i
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	owner := map[string]int{} // id or alias -> first match naming it
	for i, m := range matches {
		for _, name := range append([]string{m.ID}, m.Aliases...) {
			if j, ok := owner[name]; ok {
				parent[find(i)] = find(j)
			} else {
				owner[name] = i
			}
		}
	}
	// The worst member of a group names it: its id comes first.
	idx := make([]int, len(matches))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool {
		ma, mb := matches[idx[a]], matches[idx[b]]
		if ma.Kind != mb.Kind {
			return ma.Kind > mb.Kind
		}
		return ma.Severity > mb.Severity
	})
	groups := map[int]*Finding{}
	var order []int
	aliases := map[int]map[string]bool{}
	for _, i := range idx {
		m := matches[i]
		root := find(i)
		f, ok := groups[root]
		if !ok {
			f = &Finding{Kind: m.Kind, Severity: m.Severity}
			groups[root] = f
			aliases[root] = map[string]bool{}
			order = append(order, root)
		}
		f.IDs = append(f.IDs, m.ID)
		if m.Kind > f.Kind {
			f.Kind = m.Kind
		}
		if m.Severity > f.Severity {
			f.Severity = m.Severity
		}
		for _, a := range m.Aliases {
			aliases[root][a] = true
		}
	}
	out := make([]Finding, 0, len(order))
	for _, root := range order {
		f := groups[root]
		for a := range aliases[root] {
			if !slices.Contains(f.IDs, a) {
				f.Aliases = append(f.Aliases, a)
			}
		}
		sort.Strings(f.Aliases)
		out = append(out, *f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind > out[j].Kind
		}
		return out[i].Severity > out[j].Severity
	})
	return out
}
