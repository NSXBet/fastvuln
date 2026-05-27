// Package static is a fastvuln.Source backed by a directory of OSV JSON files.
//
// Layout: <root>/<ecosystem>/*.json. Each ecosystem directory is one shard.
// Intended for tests, CI fixtures, and air-gapped builds.
package static

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/NSXBet/fastvuln/internal/pkg/osv"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
)

// Source reads OSV JSON records from a directory.
type Source struct {
	// FS is the filesystem to read from. If nil, the OS filesystem rooted at
	// Root is used.
	FS fs.FS
	// Root is the directory containing per-ecosystem subdirectories. Required
	// when FS is nil. With FS != nil, Root is the path inside FS to walk; ""
	// (or ".") means the root of FS.
	Root string
}

// Name returns "static-fixtures".
func (s *Source) Name() string { return "static-fixtures" }

func (s *Source) fsRoot() (fs.FS, string) {
	if s.FS != nil {
		root := s.Root
		if root == "" {
			root = "."
		}
		return s.FS, root
	}
	return os.DirFS(s.Root), "."
}

// Shards lists subdirectories of Root; one per ecosystem.
func (s *Source) Shards(_ context.Context) ([]string, error) {
	fsys, root := s.fsRoot()
	entries, err := fs.ReadDir(fsys, root)
	if err != nil {
		return nil, fmt.Errorf("static: read root %q: %w", root, err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// Fetch walks every requested shard, parses each .json record, and emits
// entries for any (ecosystem, package) it finds in affected[].
func (s *Source) Fetch(ctx context.Context, shards []string, emit func(source.Entry) error) error {
	fsys, root := s.fsRoot()
	want := make(map[string]struct{}, len(shards))
	for _, sh := range shards {
		want[sh] = struct{}{}
	}
	for sh := range want {
		dir := sh
		if root != "." {
			dir = filepath.Join(root, sh)
		}
		entries, err := fs.ReadDir(fsys, dir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return fmt.Errorf("static: read %q: %w", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			path := filepath.Join(dir, e.Name())
			data, err := readAll(fsys, path)
			if err != nil {
				return fmt.Errorf("static: read %s: %w", path, err)
			}
			rec, err := osv.Parse(data)
			if err != nil {
				return fmt.Errorf("static: parse %s: %w", path, err)
			}
			for _, aff := range rec.Affected {
				if aff.Package.Ecosystem == "" || aff.Package.Name == "" {
					continue
				}
				if _, ok := want[aff.Package.Ecosystem]; !ok {
					continue
				}
				if err := emit(source.Entry{Shard: aff.Package.Ecosystem, Key: aff.Package.Name}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func readAll(fsys fs.FS, path string) ([]byte, error) {
	f, err := fsys.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}
