package filter

import "time"

// Stats describes a snapshot's measured shape.
type Stats struct {
	Shards       map[string]ShardStats
	Provenance   map[string]ShardProvenance
	BuiltAt      time.Time
	SourceDigest string // sha256 of the upstream dump used to build this filter
	TotalBytes   uint64 // measured sum of Shards[*].Bytes
}

// ShardStats describes a single shard's measured shape.
type ShardStats struct {
	EntryCount      uint64
	BitSize         uint64
	HashFunctions   uint
	EstimatedFPRate float64
	Bytes           uint64
}

// ShardProvenance records where a shard came from.
type ShardProvenance struct {
	// Generation is the upstream object generation (e.g. GCS object generation
	// for OSV's per-ecosystem all.zip). Zero if unknown.
	Generation uint64
	// Cursor is the last-processed timestamp from the source's change feed
	// (e.g. OSV's modified_id.csv). Empty if unknown.
	Cursor string
}
