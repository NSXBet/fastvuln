// Package build runs the Source → Filter pipeline.
package build

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/NSXBet/fastvuln/filter"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
)

// Config tunes a Build run.
type Config struct {
	// Shards selects which shards to load. Empty = every shard advertised by
	// any source.
	Shards []string

	// FalsePositiveRate is the default per-shard FPR target. Zero falls back to 0.001.
	FalsePositiveRate float64
	// PerShardFPR overrides FalsePositiveRate for specific shards.
	PerShardFPR map[string]float64
}

// Run executes every source for the selected shards and materializes a Filter.
//
// Per-source errors abort the build — the caller decides whether to retry or
// degrade. Manager wraps this with fallback logic.
func Run(ctx context.Context, cfg Config, sources ...source.Source) (*filter.Filter, error) {
	if len(sources) == 0 {
		return nil, errors.New("build: at least one source required")
	}

	sourceShards := make([]map[string]struct{}, len(sources))
	advertised := make(map[string]struct{})
	for i, src := range sources {
		sh, err := src.Shards(ctx)
		if err != nil {
			return nil, fmt.Errorf("build: %s: Shards: %w", src.Name(), err)
		}
		set := make(map[string]struct{}, len(sh))
		for _, s := range sh {
			set[s] = struct{}{}
			advertised[s] = struct{}{}
		}
		sourceShards[i] = set
	}

	target := make(map[string]struct{})
	if len(cfg.Shards) == 0 {
		target = advertised
	} else {
		for _, s := range cfg.Shards {
			if _, ok := advertised[s]; !ok {
				return nil, fmt.Errorf("build: requested shard %q is not advertised by any source", s)
			}
			target[s] = struct{}{}
		}
	}

	b := filter.NewBuilder(filter.BuilderConfig{
		FalsePositiveRate: cfg.FalsePositiveRate,
		PerShardFPR:       cfg.PerShardFPR,
	})
	for sh := range target {
		b.AddShard(sh)
	}

	for i, src := range sources {
		want := intersect(target, sourceShards[i])
		if len(want) == 0 {
			continue
		}
		err := src.Fetch(ctx, want, func(e source.Entry) error {
			if _, ok := target[e.Shard]; !ok {
				return nil
			}
			b.Add(e.Shard, e.Key)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("build: %s: Fetch: %w", src.Name(), err)
		}
	}

	f := b.Build()
	digestor := sha256.New()
	for _, name := range f.Shards() {
		digestor.Write([]byte(name))
	}
	for sh, st := range f.Stats().Shards {
		fmt.Fprintf(digestor, "%s/%d/%d/%d", sh, st.EntryCount, st.BitSize, st.HashFunctions)
	}
	f.SetSourceDigest("sha256:" + hex.EncodeToString(digestor.Sum(nil)))
	return f, nil
}

func intersect(a, b map[string]struct{}) []string {
	out := make([]string, 0, len(a))
	for k := range a {
		if _, ok := b[k]; ok {
			out = append(out, k)
		}
	}
	return out
}
