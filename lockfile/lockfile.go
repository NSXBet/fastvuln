// Package lockfile finds the lockfiles of a source tree and turns the
// package versions they pin into fastvuln queries.
//
// Supported: package-lock.json, bun.lock, pnpm-lock.yaml, yarn.lock, go.mod,
// uv.lock, poetry.lock and requirements.txt (pinned lines only). Parsing is
// done by osv-scalibr's extractors, imported one by one so that a binary
// using this package does not carry scalibr's container, git or database
// scanners.
package lockfile

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"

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

	"github.com/NSXBet/fastvuln"
)

var extractors = []func(*cpb.PluginConfig) (filesystem.Extractor, error){
	packagelockjson.New, bunlock.New, pnpmlock.New, yarnlock.New,
	gomod.New, uvlock.New, poetrylock.New, requirements.New,
}

// SkipDirs are never descended into: installed dependencies are covered by
// the lockfile that pinned them, and VCS metadata holds none.
var SkipDirs = []string{"node_modules", ".git", ".hg", ".svn", "vendor", ".venv", "venv"}

// Package is one package version a lockfile pins.
type Package struct {
	fastvuln.Query
	// Lockfile is the lockfile's path relative to the scanned root, with
	// forward slashes.
	Lockfile string
}

// Skipped is a lockfile entry that cannot be looked up.
type Skipped struct {
	Lockfile string
	Package  string
	// Reason: "no version", or "not pinned" for a requirement that is a
	// range (flask>=2.0) rather than a version.
	Reason string
	// Spec is the entry as written, for messages.
	Spec string
}

func (s Skipped) String() string { return fmt.Sprintf("%s: %s (%s)", s.Lockfile, s.Spec, s.Reason) }

// Result is what Extract found.
type Result struct {
	Packages  []Package
	Lockfiles []string // in walk order
	Skipped   []Skipped
}

// Extract walks root and returns every pinned package of every lockfile it
// recognizes. An unreadable or malformed lockfile is an error naming it.
func Extract(ctx context.Context, root string) (*Result, error) {
	exts := make([]filesystem.Extractor, 0, len(extractors))
	for _, newExt := range extractors {
		e, err := newExt(nil)
		if err != nil {
			return nil, err
		}
		exts = append(exts, e)
	}
	res := &Result{}
	fsys := scalibrfs.DirFS(root)
	seenLock := map[string]bool{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && slices.Contains(SkipDirs, d.Name()) {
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
				res.Lockfiles = append(res.Lockfiles, rel)
			}
			for _, pk := range inv.Packages {
				eco := pk.Ecosystem().String()
				switch {
				case eco == "Go" && pk.Name == "stdlib":
					// The go directive: the language version, not the toolchain
					// that builds the module.
					continue
				case pk.Version == "":
					res.Skipped = append(res.Skipped, Skipped{Lockfile: rel, Package: pk.Name, Reason: "no version", Spec: pk.Name})
					continue
				}
				if m, ok := pk.Metadata.(*requirements.Metadata); ok && m != nil && m.VersionComparator != "==" && m.VersionComparator != "===" {
					res.Skipped = append(res.Skipped, Skipped{Lockfile: rel, Package: pk.Name, Reason: "not pinned", Spec: pk.Name + m.VersionComparator + pk.Version})
					continue
				}
				res.Packages = append(res.Packages, Package{fastvuln.Query{Ecosystem: eco, Name: pk.Name, Version: pk.Version}, rel})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// Queries returns each distinct package version once, sorted by ecosystem,
// name and version.
func (r *Result) Queries() []fastvuln.Query {
	seen := map[fastvuln.Query]bool{}
	var qs []fastvuln.Query
	for _, p := range r.Packages {
		if !seen[p.Query] {
			seen[p.Query] = true
			qs = append(qs, p.Query)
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

// Where returns the lockfiles that pin q, in walk order.
func (r *Result) Where(q fastvuln.Query) []string {
	var out []string
	for _, p := range r.Packages {
		if p.Query == q && !slices.Contains(out, p.Lockfile) {
			out = append(out, p.Lockfile)
		}
	}
	return out
}
