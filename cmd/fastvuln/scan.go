package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gomod"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/bunlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagelockjson"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/pnpmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/yarnlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/poetrylock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/uvlock"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	scalibrfs "github.com/google/osv-scalibr/fs"

	"github.com/NSXBet/fastvuln/internal/localdb"
)

// lockfileExtractors are the osv-scalibr extractors scan uses, imported one
// by one: the plugin registry would pull container, git and database
// scanners into a consumer binary. Each passed the spike in
// docs/benchmarks.md (lockfile extraction).
var lockfileExtractors = []func(*cpb.PluginConfig) (filesystem.Extractor, error){
	packagelockjson.New, bunlock.New, pnpmlock.New, yarnlock.New,
	gomod.New, uvlock.New, poetrylock.New, requirements.New,
}

// skipDirs are never descended into: installed dependencies are covered by
// the lockfile that pinned them, and VCS metadata holds none.
var skipDirs = map[string]bool{"node_modules": true, ".git": true, ".hg": true, ".svn": true, "vendor": true, ".venv": true, "venv": true}

// scannedPackage is one package a lockfile pins.
type scannedPackage struct {
	checkQuery
	Lockfile string
}

// extractLockfiles walks root and returns every pinned package of every
// lockfile it recognizes, and the packages it had to skip (a requirement that
// is a range, not a pin, cannot be looked up).
func extractLockfiles(ctx context.Context, root string) (pkgs []scannedPackage, lockfiles []string, skipped []string, err error) {
	exts := make([]filesystem.Extractor, 0, len(lockfileExtractors))
	for _, newExt := range lockfileExtractors {
		e, err := newExt(nil)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("scan: %w", err)
		}
		exts = append(exts, e)
	}
	fsys := scalibrfs.DirFS(root)
	seenLock := map[string]bool{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		for _, e := range exts {
			if !e.FileRequired(simplefileapi.New(rel, info)) {
				continue
			}
			f, err := fsys.Open(rel)
			if err != nil {
				return err
			}
			inv, err := e.Extract(ctx, &filesystem.ScanInput{FS: fsys, Path: rel, Root: root, Info: info, Reader: f})
			_ = f.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
			if !seenLock[rel] {
				seenLock[rel] = true
				lockfiles = append(lockfiles, rel)
			}
			for _, pk := range inv.Packages {
				eco := pk.Ecosystem().String()
				switch {
				case eco == "Go" && pk.Name == "stdlib":
					// The go directive: the language version, not the toolchain
					// that builds the module.
					continue
				case pk.Version == "":
					skipped = append(skipped, fmt.Sprintf("%s: %s (no version)", rel, pk.Name))
					continue
				}
				if m, ok := pk.Metadata.(*requirements.Metadata); ok && m != nil && m.VersionComparator != "==" && m.VersionComparator != "===" {
					skipped = append(skipped, fmt.Sprintf("%s: %s%s%s (not pinned)", rel, pk.Name, m.VersionComparator, pk.Version))
					continue
				}
				pkgs = append(pkgs, scannedPackage{checkQuery{Ecosystem: eco, Name: pk.Name, Version: pk.Version}, rel})
			}
		}
		return nil
	})
	return pkgs, lockfiles, skipped, err
}

// scanQueries deduplicates the packages into check queries, in a stable order.
func scanQueries(pkgs []scannedPackage) []checkQuery {
	seen := map[checkQuery]bool{}
	var qs []checkQuery
	for _, p := range pkgs {
		if !seen[p.checkQuery] {
			seen[p.checkQuery] = true
			qs = append(qs, p.checkQuery)
		}
	}
	sort.Slice(qs, func(i, j int) bool {
		a, b := qs[i], qs[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	return qs
}

func runScan(args []string) {
	os.Exit(scan(args, os.Stdout, os.Stderr))
}

func scan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cacheDir := fs.String("cache-dir", "", "local database root (default $FASTVULN_CACHE_DIR, else the user cache dir + /fastvuln)")
	name := fs.String("name", "osv", "local database name")
	maxAge := fs.Duration("max-age", 48*time.Hour, "a database not confirmed current within this is stale: no finding exits 2")
	strict := fs.Bool("strict", false, "exit 2 when any package is unknown")
	jsonOut := fs.Bool("json", false, "print the report as JSON (schema docs/schema/check-output.v1.json)")
	if err := fs.Parse(args); err != nil {
		return exitNoAnswer
	}
	root := "."
	switch fs.NArg() {
	case 0:
	case 1:
		root = fs.Arg(0)
	default:
		fmt.Fprintln(stderr, "usage: fastvuln scan [flags] [dir]")
		return exitNoAnswer
	}

	pkgs, lockfiles, skipped, err := extractLockfiles(context.Background(), root)
	if err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return exitNoAnswer
	}
	if len(lockfiles) == 0 {
		fmt.Fprintf(stderr, "scan: no lockfile found under %s\n", root)
		return exitNoAnswer
	}

	dbRoot := *cacheDir
	if dbRoot == "" {
		if dbRoot, err = localdb.DefaultRoot(); err != nil {
			fmt.Fprintf(stderr, "scan: %v\n", err)
			return exitNoAnswer
		}
	}
	db, err := localdb.Open(dbRoot, *name)
	if err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return exitNoAnswer
	}
	rep, code, err := checkQueries(db, scanQueries(pkgs), checkOptions{MaxAge: *maxAge, Strict: *strict, Now: time.Now().UTC()})
	if err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return exitNoAnswer
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		writeScanText(stdout, rep, pkgs)
	}
	fmt.Fprintf(stderr, "scanned %d packages from %d lockfiles: %d vulnerable (%d malware), %d unknown\n",
		rep.Summary.Queries, len(lockfiles), rep.Summary.Vulnerable, rep.Summary.Malware, rep.Summary.Unknown)
	for _, s := range skipped {
		fmt.Fprintf(stderr, "skipped %s\n", s)
	}
	if rep.Database.Status != localdb.Fresh {
		fmt.Fprintln(stderr, databaseWarning(rep.Database))
	}
	return code
}

// writeScanText prints what needs attention: findings and unknowns, each
// with the lockfiles that pin it. Clean packages are only counted.
func writeScanText(w io.Writer, rep *checkReport, pkgs []scannedPackage) {
	where := map[checkQuery][]string{}
	for _, p := range pkgs {
		if !containsString(where[p.checkQuery], p.Lockfile) {
			where[p.checkQuery] = append(where[p.checkQuery], p.Lockfile)
		}
	}
	for _, r := range rep.Results {
		if r.Verdict == "not_vulnerable" {
			continue
		}
		writeCheckText(w, &checkReport{Results: []checkResult{r}})
		q := checkQuery{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version}
		fmt.Fprintf(w, "  in %s\n", strings.Join(where[q], ", "))
	}
}

func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
