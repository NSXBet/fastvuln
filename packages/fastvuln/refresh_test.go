package fastvuln_test

import (
	"context"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fixture"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
)

// Refresh, the path in front of an install, reaches the network only when
// it is due: a missing database, a fresh one polled too long ago, a stale
// one at most once a minute.
func TestRefresh(t *testing.T) {
	ctx := context.Background()
	mem := &memStream{}
	now := s0
	clock := func() time.Time { return now }
	st := &stream.Store{Backend: mem, Now: clock}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Publish(ctx, fixture.MalwareBundle("one", s0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	mem.polls = 0 // publishing reads the pointer too
	opts := fastvuln.RefreshOptions{Store: st, MaxAge: 2 * time.Hour}
	step := func(name string, advance time.Duration, want fastvuln.SyncOutcome, polls int) {
		t.Helper()
		now = now.Add(advance)
		res, err := db.Refresh(ctx, opts)
		if err != nil || res.Outcome != want || mem.polls != polls {
			t.Fatalf("%s: %+v %v, polls %d; want %s, polls %d", name, res, err, mem.polls, want, polls)
		}
	}
	step("missing", 0, fastvuln.SyncInstalled, 1)
	step("fresh, polled just now", 5*time.Minute, fastvuln.SyncSkipped, 1)
	step("fresh, last poll past PollAfter", 6*time.Minute, fastvuln.SyncUnchanged, 2)
	// The publisher stops: verified_at ages past MaxAge while polls succeed.
	step("stale: the publisher stopped", 2*time.Hour, fastvuln.SyncUnchanged, 3)
	step("stale, polled 30 s ago", 30*time.Second, fastvuln.SyncSkipped, 3)
	step("stale, polled 61 s ago", 31*time.Second, fastvuln.SyncUnchanged, 4)
}
