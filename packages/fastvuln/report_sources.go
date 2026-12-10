package fastvuln

import (
	"errors"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

// SourceHealth describes a source's snapshot and participation in a v2
// check. A stale or previously failed source may still have answered from
// its last verified snapshot.
type SourceHealth struct {
	Name            string `json:"name"`
	Status          string `json:"status"`   // fresh, stale, missing, failed or off
	Answered        bool   `json:"answered"` // at least one definitive lookup before policy
	AgeSeconds      *int64 `json:"age_seconds,omitempty"`
	CoverageReduced bool   `json:"coverage_reduced"`
}

func (c *Checker) sourceHealth(now time.Time, db Database, name string, answered, gap, feedAnswered bool) []SourceHealth {
	primary := SourceHealth{Name: name, Status: string(db.Status), Answered: answered, AgeSeconds: db.AgeSeconds}
	if c.primaryErr != nil || db.FailedAt != nil {
		primary.Status = "failed"
	}
	primary.CoverageReduced = gap || primary.Status != string(localdb.Fresh)

	feed := SourceHealth{Name: AikidoName, Answered: feedAnswered}
	switch {
	case !c.withAikido:
		feed.Status = "off"
	case errors.Is(c.aikidoError, localdb.ErrMissing):
		feed.Status = string(localdb.Missing)
	case c.aikidoError != nil:
		feed.Status = "failed"
	default:
		freshness, age := c.aikidoState.Freshness(now, c.maxAge)
		feed.Status = string(freshness)
		if !c.aikidoState.VerifiedAt.IsZero() {
			seconds := int64(age / time.Second)
			feed.AgeSeconds = &seconds
		}
		if !c.aikidoState.FailedAt.IsZero() {
			feed.Status = "failed"
		}
	}
	feed.CoverageReduced = feed.Status != string(localdb.Fresh)
	return []SourceHealth{primary, feed}
}
