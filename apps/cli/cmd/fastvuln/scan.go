package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/lockfile"
)

func runScan(args []string) {
	os.Exit(scan(args, os.Stdout, os.Stderr))
}

func scan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbf := addDBFlags(fs)
	maxAge := fs.Duration("max-age", fastvuln.DefaultMaxAge, "a database not confirmed current within this is stale: no finding exits 2")
	strict := fs.Bool("strict", false, "exit 2 when any package is unknown")
	jsonOut := fs.Bool("json", false, "print the report as JSON (schema docs/schema/check-output.v1.json)")
	rf := addRefreshFlags(fs)
	trigger := addTriggerFlag(fs)
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	root := "."
	switch fs.NArg() {
	case 0:
	case 1:
		root = fs.Arg(0)
	default:
		fmt.Fprintln(stderr, "usage: fastvuln scan [flags] [dir or lockfile]")
		if flagAfterArgs(fs) {
			fmt.Fprintln(stderr, "scan: flags go before the arguments")
		}
		return fastvuln.ExitNoAnswer
	}

	ctx := context.Background()
	found, err := lockfile.Extract(ctx, root)
	if err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	if len(found.Lockfiles) == 0 && len(found.Skipped) == 0 {
		fmt.Fprintf(stderr, "scan: no lockfile found under %s\n", root)
		return fastvuln.ExitNoAnswer
	}
	db, err := dbf.open()
	if err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	start := time.Now()
	synced := rf.run(db, *maxAge, *trigger, stderr)
	rep, err := db.Check(ctx, found.Queries(), fastvuln.CheckOptions{MaxAge: *maxAge, Strict: *strict})
	if err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	rep.Sync = synced

	rep.Skipped = found.Skipped
	record(db, checkEvent(*trigger, start, rep), stderr)
	if *jsonOut {
		writeJSON(stdout, rep)
	} else {
		writeScanText(stdout, rep, found)
	}
	fmt.Fprintf(stderr, "scanned %d packages from %d lockfiles: %d vulnerable (%d malware), %d unknown\n",
		rep.Summary.Queries, len(found.Lockfiles), rep.Summary.Vulnerable, rep.Summary.Malware, rep.Summary.Unknown)
	for _, s := range found.Skipped {
		fmt.Fprintf(stderr, "skipped %s\n", s)
	}
	if rep.Database.Status != localdb.Fresh {
		fmt.Fprintln(stderr, databaseWarning(rep.Database))
	}
	return rep.ExitCode()
}

// writeScanText prints what needs attention: findings and unknowns, each
// with the lockfiles that pin it. Clean packages are only counted.
func writeScanText(w io.Writer, rep *fastvuln.Report, found *lockfile.Result) {
	for _, r := range rep.Results {
		if r.Verdict == fastvuln.VerdictNotVulnerable {
			continue
		}
		writeCheckText(w, []fastvuln.Result{r})
		q := fastvuln.Query{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version}
		fmt.Fprintf(w, "  in %s\n", strings.Join(found.Where(q), ", "))
	}
}
