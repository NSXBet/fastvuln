package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln"
	"github.com/NSXBet/fastvuln/localdb"
)

// dbFlags select the local database, shared by sync, check and scan.
type dbFlags struct{ cacheDir, name *string }

func addDBFlags(fs *flag.FlagSet) dbFlags {
	return dbFlags{
		cacheDir: fs.String("cache-dir", "", "local database root (default $FASTVULN_CACHE_DIR, else the user cache dir + /fastvuln)"),
		name:     fs.String("name", fastvuln.DefaultName, "local database name"),
	}
}

func (f dbFlags) open() (*fastvuln.DB, error) {
	return fastvuln.Open(fastvuln.Options{CacheDir: *f.cacheDir, Name: *f.name})
}

func runCheck(args []string) {
	os.Exit(check(args, os.Stdin, os.Stdout, os.Stderr))
}

func check(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbf := addDBFlags(fs)
	maxAge := fs.Duration("max-age", fastvuln.DefaultMaxAge, "a database not confirmed current within this is stale: no finding exits 2")
	strict := fs.Bool("strict", false, "exit 2 when any query is unknown")
	stdinMode := fs.Bool("stdin", false, `read queries as a JSON array of {"ecosystem","name","version"} from stdin`)
	jsonOut := fs.Bool("json", false, "print the report as JSON (schema docs/schema/check-output.v1.json); implied by --stdin")
	if err := fs.Parse(args); err != nil {
		return fastvuln.ExitNoAnswer
	}

	var queries []fastvuln.Query
	switch {
	case *stdinMode:
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "check: --stdin takes no arguments")
			return fastvuln.ExitNoAnswer
		}
		if err := json.NewDecoder(stdin).Decode(&queries); err != nil {
			fmt.Fprintf(stderr, "check: read queries: %v\n", err)
			return fastvuln.ExitNoAnswer
		}
		*jsonOut = true
	case fs.NArg() == 3:
		queries = []fastvuln.Query{{Ecosystem: fs.Arg(0), Name: fs.Arg(1), Version: fs.Arg(2)}}
	default:
		fmt.Fprintln(stderr, "usage: fastvuln check [flags] <ecosystem> <package> <version> | fastvuln check --stdin")
		return fastvuln.ExitNoAnswer
	}

	db, err := dbf.open()
	if err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	rep, err := db.Check(context.Background(), queries, fastvuln.CheckOptions{MaxAge: *maxAge, Strict: *strict})
	if err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	if *jsonOut {
		writeJSON(stdout, rep)
	} else {
		writeCheckText(stdout, rep.Results)
	}
	if rep.Database.Status != localdb.Fresh {
		fmt.Fprintln(stderr, databaseWarning(rep.Database))
	}
	return rep.ExitCode()
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func databaseWarning(d fastvuln.Database) string {
	if d.Status == localdb.Missing {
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
			fmt.Fprintln(w, line)
		}
	}
}
