package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

// The OTLP encoder holds the exported spans and JSON payload in memory.
const maxOTLPTraceEvents = 100

// trace prints the phase tree of the last lines of the metrics log: where
// the time of a recent check or sync went.
func trace(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbf := addDBFlags(fs)
	last := fs.Int("last", 1, "how many of the most recent commands to print")
	kind := fs.String("kind", "", `only commands of this kind: "check" (check and scan) or "sync"`)
	jsonOut := fs.Bool("json", false, "print the lines as a JSON array")
	otlpOut := fs.Bool("otlp", false, fmt.Sprintf("write OTLP trace JSON to stdout (no upload, --last max %d)", maxOTLPTraceEvents))
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() != 0 || *last < 1 || (*kind != "" && *kind != events.KindCheck && *kind != events.KindSync) || (*jsonOut && *otlpOut) {
		fmt.Fprintln(stderr, "usage: fastvuln trace [--last N] [--kind check|sync] [--json|--otlp]")
		if flagAfterArgs(fs) {
			fmt.Fprintln(stderr, "trace: flags go before the arguments")
		}
		return fastvuln.ExitNoAnswer
	}
	if *otlpOut && *last > maxOTLPTraceEvents {
		fmt.Fprintf(stderr, "trace: --last must be at most %d with --otlp\n", maxOTLPTraceEvents)
		return fastvuln.ExitNoAnswer
	}
	_, err := dbf.open()
	if err != nil {
		fmt.Fprintf(stderr, "trace: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	evs, bad, err := events.Last(logDir(), *last, func(ev events.Event) bool { return *kind == "" || ev.Kind == *kind })
	if err != nil {
		fmt.Fprintf(stderr, "trace: %v\n", err)
		return fastvuln.ExitNoAnswer
	}
	if bad > 0 {
		fmt.Fprintf(stderr, "trace: skipped %d lines of another format version, or torn\n", bad)
	}
	if *otlpOut {
		skipped, err := writeOTLP(stdout, evs)
		if err != nil {
			fmt.Fprintf(stderr, "trace: write OTLP: %v\n", err)
			return fastvuln.ExitNoAnswer
		}
		if skipped > 0 {
			fmt.Fprintf(stderr, "trace: skipped %d events without valid OTLP identity or time\n", skipped)
		}
		return fastvuln.ExitClean
	}
	if *jsonOut {
		if evs == nil {
			evs = []events.Event{}
		}
		writeMetricsJSON(stdout, evs, true)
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
