// Package datasource describes advisory sources and their records.
package datasource

import (
	"context"
	"io"

	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// Source identifies one advisory database. Name is stable and doubles as
// its directory name under the cache root.
type Source struct {
	Name            string
	Redistributable bool
	Terms           string
}

// OSVName is the name of the default advisory source.
const OSVName = "osv"

// OSV describes the default source, distributed as a bundle stream rather
// than built on the client through Feed.
func OSV() Source {
	return Source{
		Name:            OSVName,
		Redistributable: true,
		Terms:           "Advisory data retains the terms of its upstream sources.",
	}
}

// Feed is a source that can be fetched and built locally.
type Feed interface {
	Source() Source
	// ResourceURL is the exact URL Fetch requests. Validators belong to that
	// resource, not to the source name or origin as a whole.
	ResourceURL() string
	// Fetch passes the last installed validator (empty for a first fetch).
	// On change, return a readable Body and the new validator. Return the
	// body without buffering the whole download so sync can bound its size.
	// On no change, set NotModified and leave Body nil.
	Fetch(ctx context.Context, previousValidator string) (FetchResult, error)
	// Records decodes the complete feed, yielding one record at a time.
	// It must stop and return any error from yield.
	Records(body io.Reader, yield func(Record) error) error
}

// FetchResult is the result of a conditional fetch. Sync closes Body.
type FetchResult struct {
	Body        io.ReadCloser
	Validator   string
	NotModified bool
}

// Record covers one package. Sync normalizes Name using the engine's rules
// for Ecosystem. Exactly one of Version, AllVersions, or Range must be set.
type Record struct {
	Ecosystem   string
	Name        string
	ID          string
	Kind        vulndb.Kind
	Version     string
	AllVersions bool
	Range       *VersionRange
}

// VersionRange starts at Introduced (inclusive) and ends at End (exclusive,
// unless EndInclusive). An empty bound is unbounded; as in OSV, "0" also
// leaves Introduced unbounded.
type VersionRange struct {
	Introduced   string
	End          string
	EndInclusive bool
}
