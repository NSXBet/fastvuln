// Package source defines the Source contract: a stream of (shard, key)
// entries that the builder turns into a Filter.
//
// Lives in internal/pkg so concrete implementations (static, osvhttp, ...)
// and the root facade can both depend on it without an import cycle. The
// root fastvuln package re-exports Source and Entry as part of its public API.
package source

import "context"

// Source is a stream of (shard, key) pairs.
//
// Sources advertise the shards they can serve via Shards. The builder asks
// only for the intersection of (config-selected shards, source-advertised
// shards) — a source that only carries npm data is never asked for anything else.
type Source interface {
	// Name is the source's stable identifier (e.g. "osv-http", "static-fixtures").
	Name() string

	// Shards lists which shards this source can provide entries for.
	Shards(ctx context.Context) ([]string, error)

	// Fetch streams entries for the requested shards via emit. The callback is
	// invoked synchronously; returning an error from emit cancels iteration.
	// Fetch must respect ctx for cancellation.
	Fetch(ctx context.Context, shards []string, emit func(Entry) error) error
}

// Entry is one (shard, key) pair emitted by a Source.
type Entry struct {
	Shard string
	Key   string
}
