package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/pkg/osvhttp"
)

// drift compares a fresh full build with the delta chain (the live bundle),
// advisory by advisory. Deltas are the only incremental path, so a bug in
// them — or an upstream feed that skipped a row — accumulates silently; a full
// rebuild from the dump is the ground truth it is checked against.
//
// Only advisories modified after the older of the two bundles' cursors may
// legitimately differ (one bundle simply hasn't seen that edit yet); OSV's
// modified feed says which those are. Any other difference is drift: the
// command lists it and exits 2. A chain bundle this binary can't read (an
// older format) exits 3: incomparable, not drift.
func runDrift(args []string) {
	fs := flag.NewFlagSet("drift", flag.ExitOnError)
	fullPath := fs.String("full", "", "bundle from build-full (ground truth)")
	chainPath := fs.String("chain", "", "bundle produced by the delta chain (the live one)")
	baseURL := fs.String("base-url", "", "OSV base URL (empty = public)")
	_ = fs.Parse(args)
	if *fullPath == "" || *chainPath == "" {
		fail("drift: --full and --chain are required")
	}

	n, err := driftReport(context.Background(), *fullPath, *chainPath, *baseURL, os.Stdout)
	if errors.Is(err, errChainUnreadable) {
		// The live bundle predates this binary's format (a format bump). It
		// can't be compared, but it must not block the full that replaces it:
		// failing here would wedge the chain, since build-delta can't read it
		// either. Exit 3 lets the workflow warn and publish.
		slog.Warn("drift: live bundle unreadable; nothing to compare", "err", err)
		os.Exit(3)
	}
	if err != nil {
		fail("drift: %v", err)
	}
	if n > 0 {
		os.Exit(2)
	}
}

// driftReport writes the comparison to w and returns how many advisories
// drifted.
func driftReport(ctx context.Context, fullPath, chainPath, baseURL string, w io.Writer) (int, error) {
	fullM, full, err := readBundle(fullPath)
	if err != nil {
		return 0, err
	}
	chainM, chain, err := readBundle(chainPath)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", errChainUnreadable, err)
	}
	src := &osvhttp.Source{BaseURL: baseURL}

	total := 0
	for _, sh := range fullM.Shards {
		c, ok := chain[sh]
		if !ok {
			fmt.Fprintf(w, "%s: missing from the chain bundle\n", sh)
			total++
			continue
		}
		since := fullM.Cursors[sh]
		if cc := chainM.Cursors[sh]; cc.Before(since) {
			since = cc
		}
		recent, _, err := src.Delta(ctx, sh, since)
		if err != nil {
			return 0, fmt.Errorf("modified feed for %s: %w", sh, err)
		}
		skip := make(map[string]bool, len(recent))
		for _, id := range recent {
			skip[id] = true
		}
		fr, err := advisoryRanges(full[sh])
		if err != nil {
			return 0, err
		}
		cr, err := advisoryRanges(c)
		if err != nil {
			return 0, err
		}
		diffs := diffByAdvisory(fr, cr, skip)
		fmt.Fprintf(w, "%s: %d advisories differ (%d modified since %s ignored)\n", sh, len(diffs), len(skip), since.Format(time.RFC3339))
		for i, d := range diffs {
			if i == 20 {
				fmt.Fprintf(w, "  … %d more\n", len(diffs)-20)
				break
			}
			fmt.Fprintln(w, "  "+d)
		}
		total += len(diffs)
	}
	return total, nil
}

var errChainUnreadable = errors.New("chain bundle unreadable")

func readBundle(path string) (*fst.Manifest, map[string]*fst.BuildShardResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	m, results, err := fst.UnpackBundleForUpdate(f)
	if err != nil {
		return nil, nil, fmt.Errorf("unpack %s: %w", path, err)
	}
	byShard := make(map[string]*fst.BuildShardResult, len(results))
	for _, r := range results {
		byShard[r.Shard] = r
	}
	return m, byShard, nil
}

// advisoryRanges renders each advisory's effective ranges as a sorted list of
// "pkg intro fixed kind" lines plus its metadata, so two bundles compare as
// plain strings: a chain that lost an advisory's malware kind, severity or
// aliases drifts as surely as one that lost a range.
func advisoryRanges(r *fst.BuildShardResult) (map[string]string, error) {
	rs, err := fst.EffectiveRanges(r)
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", r.Shard, err)
	}
	lines := map[string][]string{}
	meta := map[string]string{}
	for _, x := range rs {
		lines[x.Adv] = append(lines[x.Adv], fmt.Sprintf("%s %q %q %d", x.Pkg, x.Intro, x.Fixed, x.Kind))
		if _, ok := meta[x.Adv]; !ok {
			m := x.MetaOf()
			meta[x.Adv] = fmt.Sprintf("meta %s %s %v", m.Kind, m.Severity, m.Aliases)
		}
	}
	out := make(map[string]string, len(lines))
	for adv, ls := range lines {
		sort.Strings(ls)
		out[adv] = strings.Join(append(ls, meta[adv]), "\n")
	}
	return out, nil
}

func diffByAdvisory(full, chain map[string]string, skip map[string]bool) []string {
	var out []string
	for adv, f := range full {
		if skip[adv] {
			continue
		}
		switch c, ok := chain[adv]; {
		case !ok:
			out = append(out, adv+": missing from the chain")
		case c != f:
			out = append(out, adv+": ranges differ")
		}
	}
	for adv := range chain {
		if _, ok := full[adv]; !ok && !skip[adv] {
			out = append(out, adv+": only in the chain")
		}
	}
	sort.Strings(out)
	return out
}
