package fastvuln

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

const projectPolicyName = ".fastvuln.toml"
const maxPolicyDays = 180
const maxPolicyBytes = 64 << 10

// PolicyException accepts one advisory, optionally restricted to an exact
// ecosystem, package and version. Expires is the first inactive UTC date.
type PolicyException struct {
	ID        string `toml:"id" json:"id"`
	Ecosystem string `toml:"ecosystem" json:"ecosystem,omitempty"`
	Package   string `toml:"package" json:"package,omitempty"`
	Version   string `toml:"version" json:"version,omitempty"`
	Reason    string `toml:"reason" json:"reason"`
	Expires   string `toml:"expires" json:"expires"`
	AddedBy   string `toml:"added_by" json:"added_by,omitempty"`
	Source    string `toml:"-" json:"source"`
}

// DaysLeft returns the signed number of UTC calendar days until a validated
// exception expires. Zero and negative values mean it is already expired.
func (e PolicyException) DaysLeft(now time.Time) int {
	date, _ := time.Parse(time.DateOnly, e.Expires)
	return int((date.Unix() - now.UTC().Truncate(24*time.Hour).Unix()) / 86400)
}

func (e PolicyException) matches(q Query, m vulndb.Match) bool {
	return e.ID == m.ID &&
		(e.Ecosystem == "" || e.Ecosystem == q.Ecosystem) &&
		(e.Package == "" || fst.NormalizePkg(q.Ecosystem, e.Package) == fst.NormalizePkg(q.Ecosystem, q.Name)) &&
		(e.Version == "" || e.Version == q.Version) &&
		(m.Kind != vulndb.KindMalware || e.Ecosystem != "" && e.Package != "" && e.Version != "")
}

// LoadPolicy validates the exception files, including expired entries.
// Project entries precede user entries. root starts discovery at a directory
// or lockfile and defaults to the working directory.
func LoadPolicy(root string, now time.Time) ([]PolicyException, error) {
	return PolicyOptions{Root: root}.Load(now)
}

// PolicyOptions selects the policy files to load.
type PolicyOptions struct {
	Root      string // discovery directory or lockfile; empty uses the working directory
	File      string // load only this file, which must exist
	NoProject bool   // do not discover a project policy
}

// Load validates the selected policy files, including expired entries.
func (o PolicyOptions) Load(now time.Time) ([]PolicyException, error) {
	return o.load(now, nil)
}

func (o PolicyOptions) load(now time.Time, additionalRoots []string) ([]PolicyException, error) {
	if o.File != "" {
		return readPolicy(o.File, now, true)
	}
	var projectEntries []PolicyException
	if !o.NoProject {
		project, err := projectPolicyPath(o.Root)
		if err != nil {
			return nil, err
		}
		for _, root := range additionalRoots {
			other, err := projectPolicyPath(root)
			if err != nil {
				return nil, err
			}
			if other != project {
				// A batch can contain a query shared by different projects.
				project = ""
				break
			}
		}
		projectEntries, err = readPolicy(project, now, false)
		if err != nil {
			return nil, err
		}
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return projectEntries, nil
	}
	userEntries, err := readPolicy(filepath.Join(config, "fastvuln", "policy.toml"), now, false)
	if err != nil {
		return nil, err
	}
	return slices.Concat(projectEntries, userEntries), nil
}

func projectPolicyPath(root string) (string, error) {
	if root == "" {
		root = "."
	}
	dir, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	// A symlinked lockfile belongs to its own parent even when its target
	// does not exist. The scan still needs to report it as unreadable.
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		dir = filepath.Dir(dir)
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	var nearest string
	for {
		path := filepath.Join(dir, projectPolicyName)
		git := filepath.Join(dir, ".git")
		marker, err := os.Stat(git)
		if err == nil && marker.IsDir() {
			_, err = os.Stat(filepath.Join(git, "HEAD"))
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return path, err
		}
		if nearest == "" {
			if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
				if err != nil {
					return "", err
				}
				nearest = path
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nearest, nil
		}
		dir = parent
	}
}

func readPolicy(path string, now time.Time, required bool) ([]PolicyException, error) {
	if path == "" {
		return nil, nil
	}
	f, err := openPolicyFile(path)
	if !required && errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("policy %s: not a regular file", path)
	}
	// Bound both the initial file and any growth between stat and read.
	if info.Size() > maxPolicyBytes {
		return nil, fmt.Errorf("policy %s: exceeds %d bytes", path, maxPolicyBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPolicyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	if len(data) > maxPolicyBytes {
		return nil, fmt.Errorf("policy %s: exceeds %d bytes", path, maxPolicyBytes)
	}
	var doc struct {
		Exceptions []PolicyException `toml:"exceptions"`
	}
	md, err := toml.NewDecoder(bytes.NewReader(data)).Decode(&doc)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	if unknown := md.Undecoded(); len(unknown) != 0 {
		return nil, fmt.Errorf("policy %s: unknown key %q", path, unknown[0])
	}
	for i := range doc.Exceptions {
		e := &doc.Exceptions[i]
		if err := e.validate(now); err != nil {
			return nil, fmt.Errorf("policy %s: exception %d: %w", path, i+1, err)
		}
		e.Source = path
	}
	return doc.Exceptions, nil
}

func (e PolicyException) validate(now time.Time) error {
	if e.ID == "" || e.ID != strings.TrimSpace(e.ID) {
		return errors.New("id must be non-empty with no surrounding whitespace")
	}
	if strings.TrimSpace(e.Reason) == "" {
		return errors.New("reason must be non-empty")
	}
	if e.Ecosystem != "" && !vulndb.SupportedEcosystem(e.Ecosystem) {
		return fmt.Errorf("unsupported ecosystem %q", e.Ecosystem)
	}
	date, err := time.Parse(time.DateOnly, e.Expires)
	if err != nil || date.Format(time.DateOnly) != e.Expires {
		return errors.New("expires must be a date in YYYY-MM-DD format")
	}
	if e.DaysLeft(now) > maxPolicyDays {
		return fmt.Errorf("expires must be at most %d days ahead", maxPolicyDays)
	}
	return nil
}
