package filter

import "time"

// AlwaysContain constructs a Filter where MayContain returns true for any of
// the named shards. Used as a fail-closed fallback by Manager: when no
// snapshot can be loaded, the pre-filter cannot prove "definitely clean", so
// every query falls through to the slow path. Service stays up.
//
// Querying a shard NOT in shards still returns ErrShardNotLoaded — fail-closed
// applies only to the operator-declared dataset, not to typos.
func AlwaysContain(shards ...string) *Filter {
	f := &Filter{
		shards:    make(map[string]*shardEntry, len(shards)),
		stats:     Stats{Shards: make(map[string]ShardStats, len(shards)), BuiltAt: time.Now().UTC()},
		sentinel:  true,
	}
	for _, sh := range shards {
		f.shards[sh] = &shardEntry{bloom: nil, stats: ShardStats{}} // nil bloom signals fail-closed
		f.names = append(f.names, sh)
		f.stats.Shards[sh] = ShardStats{}
	}
	return f
}
