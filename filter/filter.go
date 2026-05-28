// Package filter is a generic, sharded probabilistic set-membership filter.
//
// It carries no OSV-specific knowledge: each shard is a named bloom filter, queries
// pick which shard to consult, and querying an unloaded shard returns a typed error
// rather than silently failing open.
package filter

import (
	"errors"
	"sort"
	"sync/atomic"
	"time"

	"github.com/bits-and-blooms/bloom/v3"
)

// ErrShardNotLoaded is returned by Filter.MayContain when the requested shard
// is not present in the loaded snapshot. Callers decide whether that means
// "fall through to the slow path" or "treat as not-found".
var ErrShardNotLoaded = errors.New("filter: shard not loaded")

// Filter is the read side of a snapshot. Safe for concurrent reads, allocation-free
// on the hot path. Hold the pointer in a tight loop to skip atomic loads.
type Filter struct {
	shards   map[string]*shardEntry
	names    []string // sorted, for stable Shards() output
	stats    Stats
	overlay  OverlayFunc // optional; consulted before the bloom on MayContain
	sentinel bool        // true only for fail-closed Filters built by AlwaysContain
}

// IsSentinel reports whether this Filter is a fail-closed fallback (built by
// AlwaysContain) rather than a real snapshot. Wire it into a readiness probe
// so a degraded pod gets pulled out of the Service rather than amplifying
// requests to the slow path.
func (f *Filter) IsSentinel() bool { return f != nil && f.sentinel }

// OverlayFunc is an optional pre-check. If it returns true, MayContain
// short-circuits to (true, nil) without consulting the bloom — meaning the
// caller treats the key as potentially vulnerable. Designed for the
// "recent-additions" overlay that closes the staleness window.
//
// Implementations must be safe for concurrent use and allocation-free.
type OverlayFunc func(shard, key string) bool

// WithOverlay returns a copy of the Filter that consults fn before the bloom.
// The copy shares the same underlying shards (immutable); only the overlay
// hook differs. Pass nil to remove the overlay.
func (f *Filter) WithOverlay(fn OverlayFunc) *Filter {
	clone := *f
	clone.overlay = fn
	return &clone
}

type shardEntry struct {
	bloom *bloom.BloomFilter
	stats ShardStats
}

// MayContain reports whether key may be in the named shard.
//
//	(false, nil)            → definitely not in the loaded shard.
//	(true,  nil)            → maybe in the shard (or a false positive).
//	(false, ErrShardNotLoaded) → shard is not present in this snapshot.
//
// The error result is the only "I don't know" signal; callers misusing the
// shard name should observe it loudly, not silently.
func (f *Filter) MayContain(shard, key string) (bool, error) {
	if f.overlay != nil && f.overlay(shard, key) {
		return true, nil
	}
	s := f.shards[shard]
	if s == nil {
		return false, ErrShardNotLoaded
	}
	if s.bloom == nil {
		// fail-closed sentinel (see AlwaysContain): can't prove negative.
		return true, nil
	}
	return s.bloom.TestString(key), nil
}

// HasShard reports whether the named shard is loaded.
func (f *Filter) HasShard(name string) bool {
	_, ok := f.shards[name]
	return ok
}

// Shards returns the loaded shard names in sorted order.
func (f *Filter) Shards() []string {
	out := make([]string, len(f.names))
	copy(out, f.names)
	return out
}

// Stats returns the snapshot's measured stats.
func (f *Filter) Stats() Stats { return f.stats }

// SetSourceDigest overrides the source digest recorded on the Filter's stats.
// Callers that compute the digest after building (e.g. once they know the
// canonical sorted entries) use this to bake it in.
func (f *Filter) SetSourceDigest(d string) { f.stats.SourceDigest = d }

// Pointer is an atomic Filter holder; Manager-style refresh code can swap
// snapshots without locks on the read side.
type Pointer struct{ v atomic.Pointer[Filter] }

// Load returns the current Filter. May be nil before the first Store.
func (p *Pointer) Load() *Filter { return p.v.Load() }

// Store swaps in a new Filter atomically.
func (p *Pointer) Store(f *Filter) { p.v.Store(f) }

// buildFilter constructs a Filter from per-shard sorted key sets. Called by Builder.
func buildFilter(perShard map[string][]string, perShardFPR map[string]float64, defaultFPR float64, sourceDigest string) *Filter {
	f := &Filter{
		shards: make(map[string]*shardEntry, len(perShard)),
		stats: Stats{
			Shards:       make(map[string]ShardStats, len(perShard)),
			BuiltAt:      time.Now().UTC(),
			SourceDigest: sourceDigest,
		},
	}
	names := make([]string, 0, len(perShard))
	for name := range perShard {
		names = append(names, name)
	}
	sort.Strings(names)
	f.names = names

	var totalBytes uint64
	for _, name := range names {
		keys := perShard[name]
		fpr := defaultFPR
		if v, ok := perShardFPR[name]; ok {
			fpr = v
		}
		n := uint(len(keys))
		if n == 0 {
			n = 1
		}
		bf := bloom.NewWithEstimates(n, fpr)
		for _, k := range keys {
			bf.AddString(k)
		}
		// Bytes is the bitset cap in bits / 8 (rounded up).
		bits := uint64(bf.Cap())
		bytes := (bits + 7) / 8
		st := ShardStats{
			EntryCount:      uint64(len(keys)),
			BitSize:         bits,
			HashFunctions:   bf.K(),
			EstimatedFPRate: fpr,
			Bytes:           bytes,
		}
		f.shards[name] = &shardEntry{bloom: bf, stats: st}
		f.stats.Shards[name] = st
		totalBytes += bytes
	}
	f.stats.TotalBytes = totalBytes
	return f
}
