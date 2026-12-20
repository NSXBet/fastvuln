// Package lockfile finds the lockfiles of a source tree and turns the
// package versions they pin into fastvuln queries.
//
// Supported: package-lock.json, bun.lock, pnpm-lock.yaml, yarn.lock, go.mod,
// uv.lock, poetry.lock, requirements.txt (pinned lines only) and
// composer.lock. Parsing is done by osv-scalibr's extractors, imported one by one so that a binary
// using this package does not carry scalibr's container, git or database
// scanners.
package lockfile

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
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
	"github.com/google/osv-scalibr/extractor/filesystem/language/php/composerlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/poetrylock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/uvlock"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

var errSymlink = errors.New("lockfile is a symlink")

var extractors = []func(*cpb.PluginConfig) (filesystem.Extractor, error){
	packagelockjson.New, bunlock.New, pnpmlock.New, yarnlock.New,
	gomod.New, uvlock.New, poetrylock.New, requirements.New,
	newComposer,
}

// composer rejects a lock that is the JSON value null, which the extractor
// would dereference.
type composer struct{ filesystem.Extractor }

func newComposer(cfg *cpb.PluginConfig) (filesystem.Extractor, error) {
	e, err := composerlock.New(cfg)
	return composer{e}, err
}

func (c composer) Extract(ctx context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return inventory.Inventory{}, err
	}
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("null")) {
		return inventory.Inventory{}, errors.New("composer.lock is null")
	}
	in := *input
	in.Reader = bytes.NewReader(b)
	return c.Extractor.Extract(ctx, &in)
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

// Result is what Extract found.
type Result struct {
	Packages  []Package
	Lockfiles []string // read, in walk order
	// Skipped lists entries that cannot be looked up (a range, no version)
	// and lockfiles or directories that could not be read: the walk goes on
	// past them.
	Skipped []fastvuln.Skip
}

// Extract walks root and returns every pinned package of every lockfile it
// recognizes; root may also be one lockfile. An unreadable directory or a
// malformed lockfile does not stop the walk: it is listed in Skipped with
// SkipUnreadable. The error is for a root that cannot be read, or ctx.
func Extract(ctx context.Context, root string) (*Result, error) {
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	only := ""
	if !rootInfo.IsDir() {
		only = filepath.Base(root)
		root = filepath.Dir(root)
	}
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
	relOf := func(p string) string {
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return filepath.ToSlash(p)
		}
		return filepath.ToSlash(rel)
	}
	unreadable := func(p string, err error) {
		res.Skipped = append(res.Skipped, fastvuln.Skip{Source: relOf(p), Reason: fastvuln.SkipUnreadable, Detail: err.Error()})
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			if p == root {
				return walkErr
			}
			unreadable(p, walkErr)
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != root && (only != "" || slices.Contains(SkipDirs, d.Name())) {
				return filepath.SkipDir
			}
			return nil
		}
		if only != "" && d.Name() != only || !d.Type().IsRegular() && d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		rel := relOf(p)
		info, err := d.Info()
		if err != nil {
			unreadable(p, err)
			return nil
		}
		for _, e := range exts {
			if !e.FileRequired(simplefileapi.New(rel, info)) {
				continue
			}
			// The install may follow this link, so omitting it would make
			// a directory scan appear complete when it was not.
			if d.Type()&fs.ModeSymlink != 0 {
				unreadable(p, errSymlink)
				break
			}
			f, err := fsys.Open(rel)
			if err != nil {
				unreadable(p, err)
				continue
			}
			inv, err := e.Extract(ctx, &filesystem.ScanInput{FS: fsys, Path: rel, Root: root, Info: info, Reader: f})
			_ = f.Close()
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				unreadable(p, err)
				continue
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
					res.Skipped = append(res.Skipped, fastvuln.Skip{Source: rel, Entry: pk.Name, Reason: fastvuln.SkipNoVersion})
					continue
				}
				if m, ok := pk.Metadata.(*requirements.Metadata); ok && m != nil && m.VersionComparator != "==" && m.VersionComparator != "===" {
					res.Skipped = append(res.Skipped, fastvuln.Skip{Source: rel, Entry: pk.Name + m.VersionComparator + pk.Version, Reason: fastvuln.SkipNotPinned})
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
