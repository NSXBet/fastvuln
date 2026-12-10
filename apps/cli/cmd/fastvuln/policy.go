package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

func addPolicyFlags(fs *flag.FlagSet) *fastvuln.PolicyOptions {
	opts := new(fastvuln.PolicyOptions)
	fs.Func("policy", "load only this policy `file`", func(path string) error {
		if path == "" {
			return errors.New("policy path must not be empty")
		}
		opts.File = path
		return nil
	})
	fs.BoolVar(&opts.NoProject, "no-project-policy", false, "ignore the project policy file (keep user policy)")
	return opts
}

func policy(args []string, stdout, stderr io.Writer) int {
	const usage = "usage: fastvuln policy <list|check> [flags]"
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, usage)
		return fastvuln.ExitClean
	}
	if len(args) == 0 || (args[0] != "list" && args[0] != "check") {
		fmt.Fprintln(stderr, usage)
		return fastvuln.ExitNoAnswer
	}
	action := args[0]
	fs := flag.NewFlagSet("policy "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "print the result as JSON")
	opts := addPolicyFlags(fs)
	if code, ok := parseFlags(fs, args[1:]); !ok {
		return code
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "policy %s: unexpected argument %q\n", action, fs.Arg(0))
		return fastvuln.ExitNoAnswer
	}

	now := time.Now()
	exceptions, err := opts.Load(now)
	if err != nil {
		fmt.Fprintf(stderr, "policy %s: %v\n", action, err)
		return fastvuln.ExitNoAnswer
	}
	if action == "check" {
		if *jsonOut {
			writeJSON(stdout, map[string]bool{"valid": true})
		} else {
			fmt.Fprintln(stdout, "policy is valid")
		}
		return fastvuln.ExitClean
	}
	type entry struct {
		fastvuln.PolicyException
		Status   string `json:"status"`
		DaysLeft int    `json:"days_left"`
	}
	entries := make([]entry, 0, len(exceptions))
	for _, e := range exceptions {
		days := e.DaysLeft(now)
		status := "active"
		if days <= 0 {
			status = "expired"
		}
		entries = append(entries, entry{e, status, days})
	}
	switch {
	case *jsonOut:
		writeJSON(stdout, map[string][]entry{"exceptions": entries})
	case len(entries) == 0:
		fmt.Fprintln(stdout, "no policy exceptions")
	default:
		for _, e := range entries {
			fmt.Fprintf(stdout, "%q: %s (%d days left, expires %s) from %q\n",
				e.ID, e.Status, e.DaysLeft, e.Expires, e.Source)
			if e.Ecosystem != "" || e.Package != "" || e.Version != "" {
				fmt.Fprintf(stdout, "  scope: ecosystem=%q package=%q version=%q\n",
					e.Ecosystem, e.Package, e.Version)
			}
			fmt.Fprintf(stdout, "  reason: %q", e.Reason)
			if e.AddedBy != "" {
				fmt.Fprintf(stdout, " (added by %q)", e.AddedBy)
			}
			fmt.Fprintln(stdout)
		}
	}
	return fastvuln.ExitClean
}

func writeSuppressed(w io.Writer, rep *fastvuln.Report) {
	var unknown map[fastvuln.Query]fastvuln.Reason
	if len(rep.Suppressed) > 0 && rep.Summary.Unknown > 0 {
		unknown = make(map[fastvuln.Query]fastvuln.Reason)
		for _, r := range rep.Results {
			if r.Verdict == fastvuln.VerdictUnknown {
				unknown[fastvuln.Query{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version}] = r.Reason
			}
		}
	}
	for _, s := range rep.Suppressed {
		e, q := s.Exception, s.Query
		fmt.Fprintf(w, "fastvuln: suppressed %q for %q %q@%q (scope ecosystem=%q package=%q version=%q), expires %s: %q from %q",
			e.ID, q.Ecosystem, q.Name, q.Version, e.Ecosystem, e.Package, e.Version, e.Expires, e.Reason, e.Source)
		if reason, ok := unknown[q]; ok {
			fmt.Fprintf(w, ", verdict remains unknown (%s)", reason)
		}
		fmt.Fprintln(w)
	}
}

func writeExpiredPolicy(w io.Writer, expired []fastvuln.PolicyException) {
	for _, e := range expired {
		fmt.Fprintf(w, "fastvuln: expired exception %q in %q (expired %s)\n",
			e.ID, e.Source, e.Expires)
	}
}
