package filter

// AddKeys inserts keys into the named shard's bloom in place, returning the
// number of keys that were not already present (best-effort, via the bloom's
// own probabilistic test-and-add).
//
// This is the append-only delta path. The name-only filter answers "did this
// package name ever appear in an advisory?" — a name that becomes vulnerable
// stays vulnerable, so insertion can only ever turn a future MayContain=false
// into true, never the reverse. The zero-false-negative guarantee is therefore
// preserved across deltas.
//
// Sizing is fixed at full-build time: the bloom was dimensioned for the
// cardinality observed then, so each delta nudges the actual false-positive
// rate up slightly. A periodic full rebuild (which re-sizes for the current
// cardinality) keeps the FPR on target — this is why the bloom pipeline pairs
// a weekly build-full with the 10-minute apply-delta, mirroring the FST one.
//
// Returns ErrShardNotLoaded if the shard is not present in the snapshot.
func (f *Filter) AddKeys(shard string, keys []string) (int, error) {
	s := f.shards[shard]
	if s == nil {
		return 0, ErrShardNotLoaded
	}
	if s.bloom == nil {
		// Fail-closed sentinel: every query already returns true; nothing to add.
		return 0, nil
	}
	added := 0
	for _, k := range keys {
		// TestAndAddString reports whether k was (probably) already present.
		if !s.bloom.TestAndAddString(k) {
			added++
		}
	}
	if added > 0 {
		s.stats.EntryCount += uint64(added)
		if f.stats.Shards == nil {
			f.stats.Shards = make(map[string]ShardStats)
		}
		f.stats.Shards[shard] = s.stats
	}
	return added, nil
}

// ProvenanceCursor returns the change-feed cursor recorded for shard (the last
// modified_id.csv timestamp the snapshot has consumed), or "" if none.
func (f *Filter) ProvenanceCursor(shard string) string {
	return f.stats.Provenance[shard].Cursor
}

// SetProvenanceCursor records the change-feed cursor for shard. The delta path
// uses it to remember how far the snapshot has advanced through OSV's
// modified_id.csv; it round-trips through WriteTo/ReadFrom.
func (f *Filter) SetProvenanceCursor(shard, cursor string) {
	if f.stats.Provenance == nil {
		f.stats.Provenance = make(map[string]ShardProvenance)
	}
	p := f.stats.Provenance[shard]
	p.Cursor = cursor
	f.stats.Provenance[shard] = p
}
