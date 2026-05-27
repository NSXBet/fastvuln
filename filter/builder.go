package filter

import "sort"

// BuilderConfig configures a Builder.
type BuilderConfig struct {
	// FalsePositiveRate is the default per-shard target FPR. Required (>0).
	FalsePositiveRate float64
	// PerShardFPR overrides FalsePositiveRate for specific shards.
	PerShardFPR map[string]float64
	// SourceDigest is recorded on the resulting Stats; opaque to Builder.
	SourceDigest string
}

// SetProvenance attaches a ShardProvenance to the named shard. Calling for a
// shard that has no entries also implicitly marks it loaded.
func (b *Builder) SetProvenance(shard string, p ShardProvenance) {
	b.AddShard(shard)
	if b.prov == nil {
		b.prov = make(map[string]ShardProvenance)
	}
	b.prov[shard] = p
}

// Builder accumulates entries across shards and materializes a Filter.
//
// Build is deterministic: given the same set of Add calls and the same
// BuilderConfig, the resulting Filter's bitsets are byte-identical (entries
// are sorted + deduplicated before insertion).
type Builder struct {
	cfg   BuilderConfig
	perSh map[string]map[string]struct{}
	prov  map[string]ShardProvenance
}

// NewBuilder constructs an empty Builder.
func NewBuilder(cfg BuilderConfig) *Builder {
	return &Builder{
		cfg:   cfg,
		perSh: make(map[string]map[string]struct{}),
	}
}

// Add records (shard, key). Duplicate (shard, key) pairs are coalesced.
func (b *Builder) Add(shard, key string) {
	m := b.perSh[shard]
	if m == nil {
		m = make(map[string]struct{})
		b.perSh[shard] = m
	}
	m[key] = struct{}{}
}

// AddShard ensures the named shard exists in the resulting Filter even if no
// entries are added to it. This is the difference between "this shard is
// loaded and clean" (HasShard=true, every MayContain=false) and "this shard
// is not loaded" (HasShard=false, MayContain returns ErrShardNotLoaded).
func (b *Builder) AddShard(shard string) {
	if _, ok := b.perSh[shard]; !ok {
		b.perSh[shard] = make(map[string]struct{})
	}
}

// Build materializes the Filter.
func (b *Builder) Build() *Filter {
	perShard := make(map[string][]string, len(b.perSh))
	for name, set := range b.perSh {
		keys := make([]string, 0, len(set))
		for k := range set {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		perShard[name] = keys
	}
	fpr := b.cfg.FalsePositiveRate
	if fpr <= 0 {
		fpr = 0.001
	}
	f := buildFilter(perShard, b.cfg.PerShardFPR, fpr, b.cfg.SourceDigest)
	if b.prov != nil {
		f.stats.Provenance = make(map[string]ShardProvenance, len(b.prov))
		for k, v := range b.prov {
			f.stats.Provenance[k] = v
		}
	}
	return f
}
