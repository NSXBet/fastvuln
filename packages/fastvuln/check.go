package fastvuln

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// SchemaVersion is the version of the report format,
// docs/schema/check-output.v1.json. It changes only additively within a
// version.
const SchemaVersion = 1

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
}

// Report is the answer to a Check, in the schema-v1 format.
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
// mapped.
func (db *DB) Check(ctx context.Context, queries []Query, opts CheckOptions) (*Report, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	maxAge := opts.MaxAge
	if maxAge == 0 {
		maxAge = DefaultMaxAge
	}
	rep := &Report{
		SchemaVersion: SchemaVersion,
		Database:      Database{Status: localdb.Missing, MaxAgeSeconds: int64(maxAge / time.Second)},
		Results:       make([]Result, 0, len(queries)),
		Strict:        opts.Strict,
	}

	var (
		engine *vulndb.Engine
		loaded = map[string]bool{}
	)
	// State and files from one directory: a Sync between reading the state
	// and opening the files must not pair one bundle's freshness with
	// another's data.
	snap, err := db.local.Snapshot()
	var st *localdb.State
	if snap != nil {
		st = snap.State
	}
	switch {
	case errors.Is(err, localdb.ErrMissing):
	case err != nil:
		return nil, err
	default:
		status, age := st.Freshness(db.now(), maxAge)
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
		need := map[string]bool{}
		for _, q := range queries {
			if slices.Contains(st.Shards, q.Ecosystem) {
				need[q.Ecosystem] = true
			}
		}
		if len(need) > 0 {
			ecosystems := make([]string, 0, len(need))
			for s := range need {
				ecosystems = append(ecosystems, s)
			}
			sort.Strings(ecosystems)
			if engine, err = snap.Engine(ecosystems, db.logger); err != nil {
				return nil, err
			}
			defer engine.Close()
			loaded = need
		}
	}

	for _, q := range queries {
		r := Result{Ecosystem: q.Ecosystem, Name: q.Name, Version: q.Version, Verdict: VerdictUnknown}
		switch {
		case !vulndb.SupportedEcosystem(q.Ecosystem):
			r.Reason = ReasonUnsupportedEcosystem
		case !loaded[q.Ecosystem]:
			r.Reason = ReasonNoDatabase
		default:
			v, matches := engine.Lookup(q.Ecosystem, q.Name, q.Version)
			r.Verdict = Verdict(v.String())
			switch v {
			case vulndb.VerdictVulnerable:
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
	return rep, nil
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
