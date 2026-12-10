package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/NSXBet/fastvuln/apps/cli/internal/installproxy"
)

type npmWorkspacePattern []string

var errNpmWorkspaceMember = errors.New("npm workspace member directory is not covered")

// Take a superset of npm's members by ignoring exclusions. Match ordinary
// globs and recursive segments. Refuse patterns we cannot bound to the
// project rather than previewing without a complete rollback snapshot.
func npmWorkspacePatterns(dir string) ([]npmWorkspacePattern, error) {
	body, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var manifest struct {
		Workspaces json.RawMessage `json:"workspaces"`
	}
	if err := json.Unmarshal(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")), &manifest); err != nil {
		return nil, fmt.Errorf("cannot read npm workspace declaration in %s: %w", dir, err)
	}
	if len(manifest.Workspaces) == 0 {
		return nil, nil
	}
	var globs []string
	if err := json.Unmarshal(manifest.Workspaces, &globs); err != nil {
		var obj struct {
			Packages []string `json:"packages"`
		}
		if err := json.Unmarshal(manifest.Workspaces, &obj); err != nil || obj.Packages == nil {
			return nil, fmt.Errorf("cannot snapshot npm workspaces in %s", dir)
		}
		globs = obj.Packages
	}
	patterns := make([]npmWorkspacePattern, 0, len(globs))
	for _, glob := range globs {
		pattern := strings.TrimLeft(glob, "!")
		if (len(glob)-len(pattern))%2 == 1 {
			continue
		}
		pattern = strings.TrimLeft(pattern, "/")
		if strings.ContainsAny(pattern, `{}()[]\:`) {
			return nil, fmt.Errorf("cannot snapshot npm workspace pattern %q", glob)
		}
		parts := strings.Split(pattern, "/")
		if slices.Contains(parts, "..") {
			return nil, fmt.Errorf("cannot snapshot npm workspace outside the project: %q", glob)
		}
		parts = slices.DeleteFunc(parts, func(s string) bool { return s == "" || s == "." })
		for _, part := range parts {
			if _, err := path.Match(part, ""); err != nil {
				return nil, fmt.Errorf("invalid npm workspace pattern %q: %w", glob, err)
			}
		}
		patterns = append(patterns, parts)
	}
	return patterns, nil
}

// partial is used to prune directories before visiting potential members.
func (p npmWorkspacePattern) match(parts []string, partial bool) bool {
	type step struct{ pattern, part int }
	seen := map[step]bool{}
	var visit func(int, int) bool
	visit = func(i, j int) bool {
		key := step{i, j}
		if seen[key] {
			return false
		}
		seen[key] = true
		if i == len(p) {
			return j == len(parts)
		}
		if j == len(parts) && partial {
			return true
		}
		if p[i] == "**" {
			return visit(i+1, j) || j < len(parts) && !strings.HasPrefix(parts[j], ".") && visit(i, j+1)
		}
		if j == len(parts) || strings.HasPrefix(parts[j], ".") && !strings.HasPrefix(p[i], ".") {
			return false
		}
		matched, _ := path.Match(p[i], parts[j])
		return matched && visit(i+1, j+1)
	}
	return visit(0, 0)
}

func npmWorkspaceManifests(root string) ([]string, error) {
	patterns, err := npmWorkspacePatterns(root)
	if err != nil || len(patterns) == 0 {
		return nil, err
	}
	var members []string
	err = filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == root {
			return nil
		}
		if !d.IsDir() && d.Type()&os.ModeSymlink == 0 {
			return nil
		}
		if d.IsDir() && d.Name() == "node_modules" {
			return fs.SkipDir
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		for _, pattern := range patterns {
			if !pattern.match(parts, true) {
				continue
			}
			if d.Type()&os.ModeSymlink != 0 {
				// Symlinked files that cannot be directories aren't workspace
				// candidates. A manifest symlink is rejected by its snapshot.
				if info, err := os.Stat(name); err == nil && info.IsDir() {
					return fmt.Errorf("cannot snapshot symlinked npm workspace path %s", name)
				}
				break
			}
			if pattern.match(parts, false) {
				manifest := filepath.Join(name, "package.json")
				if _, err := os.Lstat(manifest); err == nil {
					members = append(members, manifest)
					break
				} else if !errors.Is(err, fs.ErrNotExist) {
					return err
				}
			}
			// Other patterns can still match this directory exactly.
		}
		if d.IsDir() && !slices.ContainsFunc(patterns, func(p npmWorkspacePattern) bool { return p.match(parts, true) }) {
			return fs.SkipDir
		}
		return nil
	})
	return members, err
}

// npm can promote a member's local prefix to the workspace root. Use
// npm's own root, and refuse the implicit form when it differs from
// the caller's project. The glob matcher above is only for rollback.
func npmLocalProjectRoot(bin string, args []string) (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	cwd, err = filepath.EvalSymlinks(cwd)
	if err != nil {
		return "", err
	}
	root, err := installproxy.ReadNpmProjectRoot(context.Background(), packageManagerEnv(), cwd, bin, args)
	if err != nil {
		return "", err
	}
	if nearest := findUp(cwd, "package.json"); nearest != "" && exists(filepath.Join(root, "package.json")) {
		rel, err := filepath.Rel(root, nearest)
		if err == nil && rel != "." && filepath.IsLocal(rel) {
			return "", fmt.Errorf("%w; run from the workspace root %q with --workspace", errNpmWorkspaceMember, root)
		}
	}
	return root, nil
}
