// Package config parses the fastvuln YAML config file and translates it into
// a manager.Config + concrete Sources.
package config

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/NSXBet/fastvuln/internal/pkg/build"
	"github.com/NSXBet/fastvuln/internal/pkg/manager"
	"github.com/NSXBet/fastvuln/internal/pkg/osvhttp"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
	"github.com/NSXBet/fastvuln/internal/pkg/static"
	"gopkg.in/yaml.v3"
)

// File is the on-disk YAML schema.
type File struct {
	Shards            []string           `yaml:"shards"`
	FalsePositiveRate float64            `yaml:"false_positive_rate"`
	PerShardFPR       map[string]float64 `yaml:"per_shard_fpr"`
	RefreshInterval   string             `yaml:"refresh_interval"`
	SnapshotPath      string             `yaml:"snapshot_path"`
	Sources           []SourceSpec       `yaml:"sources"`
}

// SourceSpec is one entry in the sources: array.
type SourceSpec struct {
	Kind      string   `yaml:"kind"` // "osv-http" | "static"
	URL       string   `yaml:"url"`
	MirrorURL string   `yaml:"mirror_url"`
	Path      string   `yaml:"path"`
	Shards    []string `yaml:"shards"`
}

// Load reads and validates a YAML config from path.
func Load(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	return Parse(data)
}

// Parse decodes + validates a YAML document.
func Parse(data []byte) (*File, error) {
	var f File
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("config: parse: %w", err)
	}
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

// Validate checks the config is well-formed and internally consistent.
func (f *File) Validate() error {
	if len(f.Sources) == 0 {
		return errors.New("config: at least one source required")
	}
	for i, s := range f.Sources {
		switch s.Kind {
		case "osv-http":
		case "static":
			if s.Path == "" {
				return fmt.Errorf("config: sources[%d] (static): path required", i)
			}
		default:
			return fmt.Errorf("config: sources[%d]: unknown kind %q", i, s.Kind)
		}
	}
	if f.FalsePositiveRate < 0 || f.FalsePositiveRate >= 1 {
		return fmt.Errorf("config: false_positive_rate out of range: %v", f.FalsePositiveRate)
	}
	if f.RefreshInterval != "" {
		if _, err := time.ParseDuration(f.RefreshInterval); err != nil {
			return fmt.Errorf("config: refresh_interval: %w", err)
		}
	}
	// Shard coverage check: every requested shard must be servable by some source
	// that advertises a matching shard list, or by a source with no explicit shard
	// list (which means "all").
	if len(f.Shards) > 0 {
		for _, sh := range f.Shards {
			covered := false
			for _, src := range f.Sources {
				if len(src.Shards) == 0 || containsStr(src.Shards, sh) {
					covered = true
					break
				}
			}
			if !covered {
				return fmt.Errorf("config: requested shard %q not covered by any source", sh)
			}
		}
	}
	return nil
}

func containsStr(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// ToManagerConfig translates a parsed YAML into a manager.Config.
// Sources are constructed from SourceSpecs in order.
func (f *File) ToManagerConfig() (manager.Config, error) {
	sources := make([]source.Source, 0, len(f.Sources))
	for i, s := range f.Sources {
		src, err := newSource(s)
		if err != nil {
			return manager.Config{}, fmt.Errorf("config: sources[%d]: %w", i, err)
		}
		sources = append(sources, src)
	}
	var refresh time.Duration
	if f.RefreshInterval != "" {
		refresh, _ = time.ParseDuration(f.RefreshInterval) // already validated
	}
	return manager.Config{
		Sources: sources,
		Build: build.Config{
			Shards:            f.Shards,
			FalsePositiveRate: f.FalsePositiveRate,
			PerShardFPR:       f.PerShardFPR,
		},
		RefreshInterval: refresh,
		SnapshotPath:    f.SnapshotPath,
	}, nil
}

func newSource(s SourceSpec) (source.Source, error) {
	switch s.Kind {
	case "osv-http":
		ecos := s.Shards
		if len(ecos) == 0 {
			ecos = osvhttp.DefaultEcosystems
		}
		return &osvhttp.Source{
			BaseURL:    s.URL,
			MirrorURL:  s.MirrorURL,
			Ecosystems: ecos,
		}, nil
	case "static":
		return &static.Source{Root: s.Path}, nil
	default:
		return nil, fmt.Errorf("unknown kind %q", s.Kind)
	}
}
