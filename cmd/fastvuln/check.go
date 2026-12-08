package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/internal/localdb"
)

// The check output contract: docs/schema/check-output.v1.json (ADR-0012).
const checkSchemaVersion = 1

// Exit codes of check and scan (ADR-0012).
const (
	exitClean    = 0
	exitFindings = 1
	exitNoAnswer = 2
)

type checkQuery struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

type checkDatabase struct {
	Status        localdb.Freshness `json:"status"`
	Source        string            `json:"source,omitempty"`
	BuiltAt       *time.Time        `json:"built_at,omitempty"`
	VerifiedAt    *time.Time        `json:"verified_at,omitempty"`
	AgeSeconds    *int64            `json:"age_seconds,omitempty"`
	MaxAgeSeconds int64             `json:"max_age_seconds"`
}

type checkFinding struct {
	IDs      []string         `json:"ids"`
	Kind     fst.AdvisoryKind `json:"kind"`
	Severity fst.Severity     `json:"severity"`
	Aliases  []string         `json:"aliases,omitempty"`
}

type checkResult struct {
	Ecosystem string         `json:"ecosystem"`
	Name      string         `json:"name"`
	Version   string         `json:"version"`
	Verdict   string         `json:"verdict"`
	Reason    string         `json:"reason,omitempty"`
	Findings  []checkFinding `json:"findings,omitempty"`
}

type checkSummary struct {
	Queries    int `json:"queries"`
	Vulnerable int `json:"vulnerable"`
	Malware    int `json:"malware"`
	Unknown    int `json:"unknown"`
}

type checkReport struct {
	SchemaVersion int           `json:"schema_version"`
	Database      checkDatabase `json:"database"`
	Results       []checkResult `json:"results"`
	Summary       checkSummary  `json:"summary"`
}

// Reasons for an unknown verdict.
const (
	reasonUnsupportedEcosystem = "unsupported_ecosystem"
	reasonUnparseableVersion   = "unparseable_version"
	reasonUnevaluableRange     = "unevaluable_range"
	reasonNoDatabase           = "no_database"
)

type checkOptions struct {
	MaxAge time.Duration
	Strict bool
	Now    time.Time
}

// checkQueries answers queries from the local database. A missing database is
// not an error: every query is unknown (no_database) and the exit code says so.
func checkQueries(db *localdb.DB, queries []checkQuery, opts checkOptions) (*checkReport, int, error) {
	rep := &checkReport{
		SchemaVersion: checkSchemaVersion,
		Database:      checkDatabase{Status: localdb.Missing, MaxAgeSeconds: int64(opts.MaxAge / time.Second)},
		Results:       make([]checkResult, 0, len(queries)),
	}

	var (
		engine *fst.Engine
		loaded = map[string]bool{}
	)
	st, err := db.State()
	switch {
	case errors.Is(err, localdb.ErrMissing):
	case err != nil:
		return nil, 0, err
	default:
		status, age := st.Freshness(opts.Now, opts.MaxAge)
		secs := int64(age / time.Second)
		builtAt, verifiedAt := st.BuiltAt, st.VerifiedAt
		rep.Database = checkDatabase{Status: status, Source: st.Source, BuiltAt: &builtAt, MaxAgeSeconds: rep.Database.MaxAgeSeconds}
		if !verifiedAt.IsZero() {
			rep.Database.VerifiedAt, rep.Database.AgeSeconds = &verifiedAt, &secs
		}
		// Map only the shards the queries need.
		need := map[string]bool{}
		for _, q := range queries {
			if slices.Contains(st.Shards, q.Ecosystem) {
				need[q.Ecosystem] = true
			}
		}
		if len(need) > 0 {
			shards := make([]string, 0, len(need))
			for s := range need {
				shards = append(shards, s)
			}
			sort.Strings(shards)
			if engine, _, err = db.Engine(shards, nil); err != nil {
				return nil, 0, err
			}
			defer engine.Close()
			loaded = need
		}
	}

	for _, q := range queries {
		r := checkResult{Ecosystem: q.Ecosystem, Name: q.Name, Version: q.Version, Verdict: fst.VerdictUnknown.String()}
		switch {
		case !fst.SupportedShard(q.Ecosystem):
			r.Reason = reasonUnsupportedEcosystem
		case !loaded[q.Ecosystem]:
			r.Reason = reasonNoDatabase
		default:
			v, matches := engine.Lookup(q.Ecosystem, q.Name, q.Version)
			r.Verdict = v.String()
			switch v {
			case fst.VerdictVulnerable:
				r.Findings = groupFindings(matches)
			case fst.VerdictUnknown:
				if _, ok := fst.ParseVersion(q.Ecosystem, q.Version); !ok {
					r.Reason = reasonUnparseableVersion
				} else {
					r.Reason = reasonUnevaluableRange
				}
			}
		}
		rep.Results = append(rep.Results, r)
	}
	return rep, summarize(rep, opts.Strict), nil
}

// summarize fills the summary and returns the exit code. A finding wins over
// everything: it is actionable even from a stale database.
func summarize(rep *checkReport, strict bool) int {
	s := checkSummary{Queries: len(rep.Results)}
	for _, r := range rep.Results {
		switch r.Verdict {
		case fst.VerdictVulnerable.String():
			s.Vulnerable++
			for _, f := range r.Findings {
				if f.Kind == fst.KindMalware {
					s.Malware++
					break
				}
			}
		case fst.VerdictUnknown.String():
			s.Unknown++
		}
	}
	rep.Summary = s
	switch {
	case s.Vulnerable > 0:
		return exitFindings
	case rep.Database.Status != localdb.Fresh:
		return exitNoAnswer
	case strict && s.Unknown > 0:
		return exitNoAnswer
	}
	return exitClean
}

// groupFindings merges advisories that name each other (an id of one is an id
// or alias of another) into one finding. Grouping happens after matching, so
// ranges are never merged; a group keeps every id, the worst kind (malware
// over vuln: dedup must never hide malware) and the worst severity.
func groupFindings(matches []fst.Match) []checkFinding {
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
	groups := map[int]*checkFinding{}
	var order []int
	aliases := map[int]map[string]bool{}
	for _, i := range idx {
		m := matches[i]
		root := find(i)
		f, ok := groups[root]
		if !ok {
			f = &checkFinding{Kind: m.Kind, Severity: m.Severity}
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
	out := make([]checkFinding, 0, len(order))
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
	// Malware first, then by severity: the order a reader acts in.
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind > out[j].Kind
		}
		return out[i].Severity > out[j].Severity
	})
	return out
}

func runCheck(args []string) {
	os.Exit(check(args, os.Stdin, os.Stdout, os.Stderr))
}

func check(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cacheDir := fs.String("cache-dir", "", "local database root (default $FASTVULN_CACHE_DIR, else the user cache dir + /fastvuln)")
	name := fs.String("name", "osv", "local database name")
	maxAge := fs.Duration("max-age", 48*time.Hour, "a database not confirmed current within this is stale: no finding exits 2")
	strict := fs.Bool("strict", false, "exit 2 when any query is unknown")
	stdinMode := fs.Bool("stdin", false, `read queries as a JSON array of {"ecosystem","name","version"} from stdin`)
	jsonOut := fs.Bool("json", false, "print the report as JSON (schema docs/schema/check-output.v1.json); implied by --stdin")
	if err := fs.Parse(args); err != nil {
		return exitNoAnswer
	}

	var queries []checkQuery
	switch {
	case *stdinMode:
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "check: --stdin takes no arguments")
			return exitNoAnswer
		}
		if err := json.NewDecoder(stdin).Decode(&queries); err != nil {
			fmt.Fprintf(stderr, "check: read queries: %v\n", err)
			return exitNoAnswer
		}
		*jsonOut = true
	case fs.NArg() == 3:
		queries = []checkQuery{{Ecosystem: fs.Arg(0), Name: fs.Arg(1), Version: fs.Arg(2)}}
	default:
		fmt.Fprintln(stderr, "usage: fastvuln check [flags] <ecosystem> <package> <version> | fastvuln check --stdin")
		return exitNoAnswer
	}

	root := *cacheDir
	if root == "" {
		var err error
		if root, err = localdb.DefaultRoot(); err != nil {
			fmt.Fprintf(stderr, "check: %v\n", err)
			return exitNoAnswer
		}
	}
	db, err := localdb.Open(root, *name)
	if err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return exitNoAnswer
	}
	rep, code, err := checkQueries(db, queries, checkOptions{MaxAge: *maxAge, Strict: *strict, Now: time.Now().UTC()})
	if err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return exitNoAnswer
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		writeCheckText(stdout, rep)
	}
	if rep.Database.Status != localdb.Fresh {
		fmt.Fprintln(stderr, databaseWarning(rep.Database))
	}
	return code
}

func databaseWarning(d checkDatabase) string {
	if d.Status == localdb.Missing {
		return "fastvuln: no local database; run `fastvuln sync`"
	}
	age := "unknown"
	if d.AgeSeconds != nil {
		age = (time.Duration(*d.AgeSeconds) * time.Second).Round(time.Minute).String()
	}
	return fmt.Sprintf("fastvuln: database is stale (verified %s ago, max age %s); run `fastvuln sync`", age, time.Duration(d.MaxAgeSeconds)*time.Second)
}

func writeCheckText(w io.Writer, rep *checkReport) {
	for _, r := range rep.Results {
		head := fmt.Sprintf("%s %s@%s: %s", r.Ecosystem, r.Name, r.Version, strings.ReplaceAll(r.Verdict, "_", " "))
		if r.Reason != "" {
			head += " (" + strings.ReplaceAll(r.Reason, "_", " ") + ")"
		}
		fmt.Fprintln(w, head)
		for _, f := range r.Findings {
			line := fmt.Sprintf("  %s %s %s", f.Kind, f.Severity, strings.Join(f.IDs, ", "))
			if len(f.Aliases) > 0 {
				line += " (aka " + strings.Join(f.Aliases, ", ") + ")"
			}
			fmt.Fprintln(w, line)
		}
	}
}
