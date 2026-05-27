package filter

import "time"

// Stats describes a snapshot's measured shape.
type Stats struct {
	Shards       map[string]ShardStats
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
