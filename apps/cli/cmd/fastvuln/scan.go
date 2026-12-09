package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/lockfile"
)

func runScan(args []string) {
	os.Exit(scan(args, os.Stdout, os.Stderr))
}

func scan(args []string, stdout, stderr io.Writer) (code int) {
	l := startCommand(events.KindCheck, "", stderr)
	defer l.finish(&code)
	rec := l.rec
	sp := rec.Start(events.SpanFlags)
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbf := addDBFlags(fs)
	maxAge := fs.Duration("max-age", fastvuln.DefaultMaxAge, "a database not confirmed current within this is stale: no finding exits 2")
	strict := fs.Bool("strict", false, "exit 2 when any package is unknown")
	jsonOut := fs.Bool("json", false, "print the report as JSON")
	schemaVersion := addSchemaVersionFlag(fs)
	policy := addPolicyFlags(fs)
	rf := addRefreshFlags(fs)
	trigger := addTriggerFlag(fs)
	var exact []string
	fs.Func("lockfile", "scan an exact lockfile (repeatable, instead of a directory)", func(path string) error {
		exact = append(exact, path)
		return nil
	})
	code, ok := parseFlags(fs, args)
	l.ev.Trigger = *trigger
	if !ok {
		rec.End(sp)
		if code != fastvuln.ExitClean {
			return l.usage()
		}
		return code
	}
	if len(exact) > 0 && fs.NArg() != 0 {
		fmt.Fprintln(stderr, "scan: --lockfile cannot be combined with a positional path")
		return l.usage()
	}
	if !validSchemaVersion(*schemaVersion, stderr) {
		rec.End(sp)
		return l.usage()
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
		return l.usage()
	}
	rec.End(sp)

	ctx := events.WithRecorder(context.Background(), rec)
	sp = rec.Start(events.SpanLockfileParse)
	found, err := extractScanInputs(ctx, root, exact)
	if err != nil {
		rec.End(sp)
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return l.fail(err)
	}
	rec.Set(sp, events.Int(events.AttrLockfiles, len(found.Lockfiles)), events.Int(events.AttrSkipped, len(found.Skipped)))
	rec.End(sp)
	if len(found.Lockfiles) == 0 && len(found.Skipped) == 0 {
		fmt.Fprintf(stderr, "scan: no lockfile found under %s\n", root)
		return l.usage()
	}
	db, err := dbf.locate(rec)
	if err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return l.fail(err)
	}
	synced, syncErr := rf.sync(ctx, l, db, *maxAge, stderr)
	policyRoot := root
	var additionalPolicyRoots []string
	if len(exact) > 0 {
		policyRoot = exact[0]
		additionalPolicyRoots = exact[1:]
	}
	rep, err := db.Check(ctx, found.Queries(), db.options(fastvuln.CheckOptions{
		MaxAge: *maxAge, Strict: *strict, SchemaVersion: *schemaVersion, PolicyRoot: policyRoot,
		AdditionalPolicyRoots: additionalPolicyRoots, PolicyFile: policy.File, NoProjectPolicy: policy.NoProject,
	}))
	if err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return l.fail(err)
	}
	rep.Sync = synced
	warnSources(stderr, rep)

	rep.Skipped = found.Skipped
	l.answered(rep, syncErr)
	sp = rec.Start(events.SpanReportRender)
	defer rec.End(sp)
	jsonReport := *jsonOut || *schemaVersion == fastvuln.PolicySchemaVersion
	rec.Set(sp, events.Bool(events.AttrJSON, jsonReport))
	if jsonReport {
		writeJSON(stdout, rep)
	} else {
		writeScanText(stdout, rep, found)
		writeSuppressed(stdout, rep)
	}
	fmt.Fprintf(stderr, "scanned %d packages from %d lockfiles: %d vulnerable (%d malware), %d unknown\n",
		rep.Summary.Queries, len(found.Lockfiles), rep.Summary.Vulnerable, rep.Summary.Malware, rep.Summary.Unknown)
	if rep.Summary.Suppressed != 0 {
		fmt.Fprintf(stderr, "suppressed %d findings by policy\n", rep.Summary.Suppressed)
	}
	writeSuppressed(stderr, rep)
	if rep.SchemaVersion == fastvuln.SchemaVersion {
		writeExpiredPolicy(stderr, rep.ExpiredPolicy)
	}
	for _, s := range found.Skipped {
		fmt.Fprintf(stderr, "skipped %s\n", s)
	}
	if rep.Database.Status != localdb.Fresh {
		fmt.Fprintln(stderr, databaseWarning(rep.Database))
	}
	return rep.ExitCode()
}

func extractScanInputs(ctx context.Context, root string, exact []string) (*lockfile.Result, error) {
	if len(exact) == 0 {
		return lockfile.Extract(ctx, root)
	}
	result := &lockfile.Result{}
	for _, path := range exact {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return nil, fmt.Errorf("expected a lockfile, got %q", path)
		}
		found, err := lockfile.Extract(ctx, path)
		if err != nil {
			return nil, err
		}
		if len(found.Lockfiles) == 0 && len(found.Skipped) == 0 {
			return nil, fmt.Errorf("no supported lockfile at %q", path)
		}
		// Each extraction reports paths relative to that file's parent.
		// Keep the specified path so equal basenames remain distinguishable.
		source := filepath.ToSlash(path)
		if len(found.Lockfiles) > 0 {
			result.Lockfiles = append(result.Lockfiles, source)
		}
		for _, pkg := range found.Packages {
			pkg.Lockfile = source
			result.Packages = append(result.Packages, pkg)
		}
		for _, skip := range found.Skipped {
			skip.Source = source
			result.Skipped = append(result.Skipped, skip)
		}
	}
	return result, nil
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
