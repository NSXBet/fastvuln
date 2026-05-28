package overlay_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/filter"
	"github.com/NSXBet/fastvuln/internal/pkg/overlay"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
)

// stubDelta is a controllable DeltaSource for tests.
type stubDelta struct {
	mu       sync.Mutex
	queue    map[string][]queueEntry // shard → ordered list of "what to return on next call"
	records  map[string][]source.Entry // (shard,id) key → entries to return for FetchRecord
	deltaErr error
	calls    atomic.Int32
}

type queueEntry struct {
	ids    []string
	cursor string
}

func newStub() *stubDelta {
	return &stubDelta{
		queue:   make(map[string][]queueEntry),
		records: make(map[string][]source.Entry),
	}
}

func (s *stubDelta) push(shard string, ids []string, cursor string, recs map[string][]source.Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queue[shard] = append(s.queue[shard], queueEntry{ids: ids, cursor: cursor})
	for id, entries := range recs {
		s.records[shard+"/"+id] = entries
	}
}

func (s *stubDelta) Delta(_ context.Context, shard, _ string) ([]string, string, error) {
	s.calls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deltaErr != nil {
		return nil, "", s.deltaErr
	}
	q := s.queue[shard]
	if len(q) == 0 {
		return nil, "", nil
	}
	head := q[0]
	s.queue[shard] = q[1:]
	return head.ids, head.cursor, nil
}

func (s *stubDelta) FetchRecord(_ context.Context, shard, id string) ([]source.Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.records[shard+"/"+id]; ok {
		return v, nil
	}
	return nil, errors.New("no record")
}

func TestOverlay_PollOnceAddsEntries(t *testing.T) {
	s := newStub()
	s.push("npm", []string{"GHSA-aaa"}, "T1",
		map[string][]source.Entry{"GHSA-aaa": {{Shard: "npm", Key: "new-pkg-a"}}})

	o := overlay.New(s, overlay.Config{Shards: []string{"npm"}})
	if err := o.PollOnce(context.Background(), "npm"); err != nil {
		t.Fatal(err)
	}
	if !o.Contains("npm", "new-pkg-a") {
		t.Fatalf("overlay missing new-pkg-a after poll; stats=%+v", o.Stats())
	}
	if o.Contains("npm", "unknown-pkg") {
		t.Fatalf("overlay falsely reported unknown-pkg")
	}
}

func TestOverlay_ContainsZeroAllocs(t *testing.T) {
	s := newStub()
	s.push("npm", []string{"GHSA-aaa"}, "T1",
		map[string][]source.Entry{"GHSA-aaa": {{Shard: "npm", Key: "lodash"}}})
	o := overlay.New(s, overlay.Config{Shards: []string{"npm"}})
	_ = o.PollOnce(context.Background(), "npm")

	got := testing.AllocsPerRun(1000, func() {
		_ = o.Contains("npm", "lodash")
	})
	if got != 0 {
		t.Fatalf("Contains hot-path allocates %.2f/op (want 0)", got)
	}
}

func TestOverlay_IntegrationWithFilter(t *testing.T) {
	// Build a filter that does NOT know about new-pkg-a (it's a fresh advisory).
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	b.Add("npm", "old-vulnerable-pkg")
	b.AddShard("npm")
	f := b.Build()

	// Sanity: bloom says new-pkg-a is clean.
	got, _ := f.MayContain("npm", "new-pkg-a")
	if got {
		t.Fatalf("baseline: bloom unexpectedly says new-pkg-a is in set")
	}

	// Wire overlay that contains new-pkg-a.
	s := newStub()
	s.push("npm", []string{"GHSA-aaa"}, "T1",
		map[string][]source.Entry{"GHSA-aaa": {{Shard: "npm", Key: "new-pkg-a"}}})
	o := overlay.New(s, overlay.Config{Shards: []string{"npm"}})
	if err := o.PollOnce(context.Background(), "npm"); err != nil {
		t.Fatal(err)
	}

	fOverlay := f.WithOverlay(o.AsFilterHook())

	// Now MayContain should return true via the overlay.
	got, err := fOverlay.MayContain("npm", "new-pkg-a")
	if err != nil || !got {
		t.Fatalf("expected overlay hit for new-pkg-a; got=%v err=%v", got, err)
	}
	// And the original filter is untouched.
	got, _ = f.MayContain("npm", "new-pkg-a")
	if got {
		t.Fatalf("original filter was mutated by WithOverlay")
	}
	// The old vuln still hits via the bloom layer.
	got, _ = fOverlay.MayContain("npm", "old-vulnerable-pkg")
	if !got {
		t.Fatalf("bloom hit lost after WithOverlay")
	}
}

func TestOverlay_TTLEviction(t *testing.T) {
	s := newStub()
	// First poll: add entry.
	s.push("npm", []string{"GHSA-old"}, "T1",
		map[string][]source.Entry{"GHSA-old": {{Shard: "npm", Key: "ephemeral"}}})
	// Second poll: no new ids.
	s.push("npm", nil, "T2", nil)

	o := overlay.New(s, overlay.Config{
		Shards:        []string{"npm"},
		HistoryWindow: 10 * time.Millisecond,
	})

	_ = o.PollOnce(context.Background(), "npm")
	if !o.Contains("npm", "ephemeral") {
		t.Fatal("ephemeral missing after first poll")
	}

	// Wait beyond HistoryWindow then poll again to trigger eviction.
	time.Sleep(20 * time.Millisecond)
	_ = o.PollOnce(context.Background(), "npm")
	if o.Contains("npm", "ephemeral") {
		t.Fatalf("ephemeral should have been evicted after TTL; stats=%+v", o.Stats())
	}
}

func TestOverlay_StartStop(t *testing.T) {
	s := newStub()
	// Seed two poll cycles' worth of data so the background loop has work.
	s.push("npm", []string{"GHSA-1"}, "T1",
		map[string][]source.Entry{"GHSA-1": {{Shard: "npm", Key: "k1"}}})
	s.push("npm", []string{"GHSA-2"}, "T2",
		map[string][]source.Entry{"GHSA-2": {{Shard: "npm", Key: "k2"}}})

	o := overlay.New(s, overlay.Config{
		Shards:              []string{"npm"},
		DefaultPollInterval: 20 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	o.Start(ctx)

	// Wait for both polls to happen.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if o.Contains("npm", "k1") && o.Contains("npm", "k2") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !o.Contains("npm", "k1") || !o.Contains("npm", "k2") {
		t.Fatalf("polling did not pick up entries within deadline; stats=%+v", o.Stats())
	}

	cancel()
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOverlay_StatsExpose(t *testing.T) {
	s := newStub()
	s.push("npm", []string{"GHSA-x"}, "T1",
		map[string][]source.Entry{"GHSA-x": {{Shard: "npm", Key: "x"}}})

	o := overlay.New(s, overlay.Config{Shards: []string{"npm"}})
	_ = o.PollOnce(context.Background(), "npm")
	st := o.Stats()
	npm, ok := st["npm"]
	if !ok {
		t.Fatalf("stats missing npm: %+v", st)
	}
	if npm.Size != 1 {
		t.Fatalf("stats size=%d want 1", npm.Size)
	}
	if npm.LastPoll.IsZero() {
		t.Fatalf("stats LastPoll not set")
	}
	if npm.Cursor != "T1" {
		t.Fatalf("stats cursor=%q want T1", npm.Cursor)
	}
}
