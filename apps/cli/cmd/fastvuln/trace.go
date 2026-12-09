package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// trace prints the phase tree of the last lines of the metrics log: where
// the time of a recent check or sync went.
func trace(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbf := addDBFlags(fs)
	last := fs.Int("last", 1, "how many of the most recent commands to print")
	kind := fs.String("kind", "", `only commands of this kind: "check" (check and scan) or "sync"`)
	jsonOut := fs.Bool("json", false, "print the lines as a JSON array")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() != 0 || *last < 1 || (*kind != "" && *kind != events.KindCheck && *kind != events.KindSync) {
		fmt.Fprintln(stderr, "usage: fastvuln trace [--last N] [--kind check|sync] [--json]")
		if flagAfterArgs(fs) {
			fmt.Fprintln(stderr, "trace: flags go before the arguments")
		}
		return fastvuln.ExitNoAnswer
	}
	db, err := dbf.open()
	if err != nil {
		fmt.Fprintf(stderr, "trace: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	evs, bad, err := events.Last(db.LogDir(), *last, func(ev events.Event) bool { return *kind == "" || ev.Kind == *kind })
	if err != nil {
		fmt.Fprintf(stderr, "trace: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	if bad > 0 {
		fmt.Fprintf(stderr, "trace: skipped %d lines of another format version, or torn\n", bad)
	}
	if *jsonOut {
		out := make([]events.Event, 0, len(evs))
		for _, ev := range evs {
			out = append(out, exported(ev))
		}
		writeJSON(stdout, out)
		return fastvuln.ExitClean
	}
	if len(evs) == 0 {
		fmt.Fprintln(stderr, "trace: no events")
		return fastvuln.ExitClean
	}
	for i, ev := range evs {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		writeTree(stdout, ev)
	}
	return fastvuln.ExitClean
}
