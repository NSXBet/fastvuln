package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

// dbFlags select the local database, shared by sync, check and scan.
type dbFlags struct{ cacheDir, name *string }

func addDBFlags(fs *flag.FlagSet) dbFlags {
	return dbFlags{
		cacheDir: fs.String("cache-dir", "", "local database root (default $FASTVULN_CACHE_DIR, else the user cache dir + /fastvuln)"),
		name:     fs.String("name", fastvuln.DefaultName, "local database name"),
	}
}

func (f dbFlags) open() (*localSources, error) {
	return openSources(*f.cacheDir, *f.name)
}

// locate is open, recorded as the db.locate span.
func (f dbFlags) locate(rec *events.Recorder) (*localSources, error) {
	sp := rec.Start(events.SpanDBLocate)
	defer rec.End(sp)
	return f.open()
}

func runCheck(args []string) {
	os.Exit(check(args, os.Stdin, os.Stdout, os.Stderr))
}

func check(args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	l := startCommand(events.KindCheck, "", stderr)
	defer l.finish(&code)
	rec := l.rec
	sp := rec.Start(events.SpanFlags)
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbf := addDBFlags(fs)
	maxAge := fs.Duration("max-age", fastvuln.DefaultMaxAge, "a database not confirmed current within this is stale: no finding exits 2")
	strict := fs.Bool("strict", false, "exit 2 when any query is unknown")
	stdinMode := fs.Bool("stdin", false, `read queries as a JSON array of {"ecosystem","name","version"} from stdin`)
	jsonOut := fs.Bool("json", false, "print the report as JSON; implied by --stdin")
	schemaVersion := addSchemaVersionFlag(fs)
	policy := addPolicyFlags(fs)
	rf := addRefreshFlags(fs)
	trigger := addTriggerFlag(fs)
	serveMode := fs.Bool("serve", false, "answer a JSON array of queries per stdin line with one report per stdout line, until end of input (for install hooks)")
	code, ok := parseFlags(fs, args)
	l.ev.Trigger = *trigger
	if !ok {
		rec.End(sp)
		if code != fastvuln.ExitClean {
			return l.usage()
		}
		return code
	}
	if !validSchemaVersion(*schemaVersion, stderr) {
		rec.End(sp)
		return l.usage()
	}
	opts := fastvuln.CheckOptions{
		MaxAge: *maxAge, Strict: *strict, SchemaVersion: *schemaVersion,
		PolicyFile: policy.File, NoProjectPolicy: policy.NoProject,
	}
	if *serveMode {
		rec.End(sp)
		if fs.NArg() != 0 || *stdinMode {
			fmt.Fprintln(stderr, "check: --serve takes no arguments and no --stdin")
			return l.usage()
		}
		db, err := dbf.locate(rec)
		if err != nil {
			fmt.Fprintf(stderr, "check: %v\n", err)
			return l.fail(err)
		}
		return serve(l, db, db.options(opts), rf, stdin, stdout, stderr)
	}

	var queries []fastvuln.Query
	switch {
	case *stdinMode:
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "check: --stdin takes no arguments")
			return l.usage()
		}
		var err error
		if queries, err = readQueries(stdin); err != nil {
			fmt.Fprintf(stderr, "check: read queries: %v\n", err)
			return l.usage()
		}
		*jsonOut = true
	case fs.NArg() == 3:
		queries = []fastvuln.Query{{Ecosystem: fs.Arg(0), Name: fs.Arg(1), Version: fs.Arg(2)}}
	default:
		fmt.Fprintln(stderr, "usage: fastvuln check [flags] <ecosystem> <package> <version> | fastvuln check --stdin")
		if flagAfterArgs(fs) {
			fmt.Fprintln(stderr, "check: flags go before the arguments")
		}
		return l.usage()
	}
	rec.End(sp)

	db, err := dbf.locate(rec)
	if err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return l.fail(err)
	}
	ctx := events.WithRecorder(context.Background(), rec)
	synced, syncErr := rf.sync(ctx, l, db, *maxAge, stderr)
	rep, err := db.Check(ctx, queries, db.options(opts))
	if err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return l.fail(err)
	}
	rep.Sync = synced
	l.answered(rep, syncErr)
	sp = rec.Start(events.SpanReportRender)
	jsonReport := *jsonOut || *schemaVersion == fastvuln.PolicySchemaVersion
	if jsonReport {
		writeJSON(stdout, rep)
	} else {
		writeCheckText(stdout, rep.Results)
		writeSuppressed(stdout, rep)
	}
	writeSuppressed(stderr, rep)
	if rep.SchemaVersion == fastvuln.SchemaVersion {
		writeExpiredPolicy(stderr, rep.ExpiredPolicy)
	}
	warnSources(stderr, rep)
	if rep.Database.Status != localdb.Fresh {
		fmt.Fprintln(stderr, databaseWarning(rep.Database))
	}
	rec.Set(sp, events.Bool(events.AttrJSON, jsonReport))
	rec.End(sp)
	return rep.ExitCode()
}

func addSchemaVersionFlag(fs *flag.FlagSet) *int {
	return fs.Int("schema-version", fastvuln.SchemaVersion, "JSON report version (2 includes source coverage and exception details, implies --json)")
}

func validSchemaVersion(version int, stderr io.Writer) bool {
	if version == fastvuln.SchemaVersion || version == fastvuln.PolicySchemaVersion {
		return true
	}
	fmt.Fprintf(stderr, "unsupported report schema version %d\n", version)
	return false
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func databaseWarning(d fastvuln.Database) string {
	if d.Status == localdb.Missing {
		if d.LastError != "" {
			return fmt.Sprintf("fastvuln: cannot use the OSV database: %s; run `fastvuln sync`", d.LastError)
		}
		return "fastvuln: no local database; run `fastvuln sync`"
	}
	age := "unknown"
	if d.AgeSeconds != nil {
		age = (time.Duration(*d.AgeSeconds) * time.Second).Round(time.Minute).String()
	}
	return fmt.Sprintf("fastvuln: database is stale (verified %s ago, max age %s); run `fastvuln sync`", age, time.Duration(d.MaxAgeSeconds)*time.Second)
}

func writeCheckText(w io.Writer, results []fastvuln.Result) {
	for _, r := range results {
		head := fmt.Sprintf("%s %s@%s: %s", r.Ecosystem, r.Name, r.Version, strings.ReplaceAll(string(r.Verdict), "_", " "))
		if r.Reason != "" {
			head += " (" + strings.ReplaceAll(string(r.Reason), "_", " ") + ")"
		}
		fmt.Fprintln(w, head)
		for _, f := range r.Findings {
			line := fmt.Sprintf("  %s %s %s", f.Kind, f.Severity, strings.Join(f.IDs, ", "))
			if len(f.Aliases) > 0 {
				line += " (aka " + strings.Join(f.Aliases, ", ") + ")"
			}
			if link := f.URL(); link != "" {
				line += " " + link
			}
			fmt.Fprintln(w, line)
		}
	}
}

// parseFlags parses args; ok false means return code now (0 for -h).
func parseFlags(fs *flag.FlagSet, args []string) (code int, ok bool) {
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		return fastvuln.ExitClean, false
	}
	if err != nil {
		return fastvuln.ExitNoAnswer, false
	}
	return 0, true
}

// flagAfterArgs reports a "-x" among the positional arguments: Go flags stop
// at the first argument, so it was taken as one.
func flagAfterArgs(fs *flag.FlagSet) bool {
	for _, a := range fs.Args() {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			return true
		}
	}
	return false
}

// readQueries reads one JSON array of queries: every field required, no
// other field, nothing after it. A typo must not read as a clean answer.
func readQueries(r io.Reader) ([]fastvuln.Query, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var queries []fastvuln.Query
	if err := dec.Decode(&queries); err != nil {
		return nil, err
	}
	if queries == nil {
		return nil, errors.New("want a JSON array of queries")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the JSON array")
	}
	for i, q := range queries {
		if q.Ecosystem == "" || q.Name == "" || q.Version == "" {
			return nil, fmt.Errorf("query %d: ecosystem, name and version are required", i)
		}
	}
	return queries, nil
}
