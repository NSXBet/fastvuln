package filter_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/NSXBet/fastvuln/filter"
)

func TestMayContain_KnownPositive(t *testing.T) {
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	b.Add("npm", "lodash")
	b.Add("npm", "minimist")
	b.Add("PyPI", "requests")
	f := b.Build()

	cases := []struct {
		shard, key string
	}{
		{"npm", "lodash"},
		{"npm", "minimist"},
		{"PyPI", "requests"},
	}
	for _, c := range cases {
		got, err := f.MayContain(c.shard, c.key)
		if err != nil {
			t.Fatalf("%s/%s: unexpected error: %v", c.shard, c.key, err)
		}
		if !got {
			t.Fatalf("%s/%s: expected MayContain=true (zero false negatives)", c.shard, c.key)
		}
	}
}

func TestMayContain_UnknownShard(t *testing.T) {
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	b.Add("npm", "lodash")
	f := b.Build()

	got, err := f.MayContain("PyPI", "requests")
	if !errors.Is(err, filter.ErrShardNotLoaded) {
		t.Fatalf("expected ErrShardNotLoaded, got err=%v got=%v", err, got)
	}
	if got {
		t.Fatalf("expected got=false on ErrShardNotLoaded, got true")
	}
}

func TestHasShardAndShards(t *testing.T) {
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	b.Add("npm", "x")
	b.AddShard("PyPI") // empty but loaded
	f := b.Build()

	if !f.HasShard("npm") || !f.HasShard("PyPI") {
		t.Fatalf("HasShard wrong: shards=%v", f.Shards())
	}
	if f.HasShard("Go") {
		t.Fatalf("HasShard returned true for unloaded shard")
	}

	// Empty shard answers cleanly: MayContain=false, no error.
	got, err := f.MayContain("PyPI", "anything")
	if err != nil || got {
		t.Fatalf("empty shard: want (false, nil), got (%v, %v)", got, err)
	}

	want := []string{"PyPI", "npm"}
	got2 := f.Shards()
	if len(got2) != len(want) {
		t.Fatalf("Shards len: got %d want %d", len(got2), len(want))
	}
	for i := range want {
		if got2[i] != want[i] {
			t.Fatalf("Shards order: got %v want %v", got2, want)
		}
	}
}

func TestZeroFalseNegatives(t *testing.T) {
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	const n = 5000
	for i := 0; i < n; i++ {
		b.Add("npm", fmt.Sprintf("pkg-%d", i))
	}
	f := b.Build()
	for i := 0; i < n; i++ {
		got, err := f.MayContain("npm", fmt.Sprintf("pkg-%d", i))
		if err != nil || !got {
			t.Fatalf("false negative at i=%d: got=%v err=%v", i, got, err)
		}
	}
}

func TestFPRWithinBudget(t *testing.T) {
	const (
		n         = 10000
		fpr       = 0.01
		tolerance = 1.5
		queries   = 50000
	)
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: fpr})
	for i := 0; i < n; i++ {
		b.Add("npm", fmt.Sprintf("pkg-%d", i))
	}
	f := b.Build()

	hits := 0
	for i := 0; i < queries; i++ {
		// Querying for keys not in the set.
		got, err := f.MayContain("npm", fmt.Sprintf("nopkg-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		if got {
			hits++
		}
	}
	observed := float64(hits) / float64(queries)
	budget := fpr * tolerance
	if observed > budget {
		t.Fatalf("observed FPR %.4f exceeds %.4f (= configured %.4f × %v)", observed, budget, fpr, tolerance)
	}
	t.Logf("observed FPR = %.4f (budget %.4f)", observed, budget)
}

func TestDeterministicBuild(t *testing.T) {
	mk := func() *filter.Filter {
		b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
		// Insert in different orders; sets should coalesce identically.
		b.Add("npm", "lodash")
		b.Add("npm", "minimist")
		b.Add("npm", "lodash") // dup
		b.Add("PyPI", "requests")
		return b.Build()
	}
	mk2 := func() *filter.Filter {
		b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
		b.Add("PyPI", "requests")
		b.Add("npm", "minimist")
		b.Add("npm", "lodash")
		return b.Build()
	}
	a, c := mk(), mk2()
	if a.Stats().TotalBytes != c.Stats().TotalBytes {
		t.Fatalf("TotalBytes diverged: a=%d c=%d", a.Stats().TotalBytes, c.Stats().TotalBytes)
	}
	for _, sh := range a.Shards() {
		if a.Stats().Shards[sh] != c.Stats().Shards[sh] {
			t.Fatalf("shard %s stats diverged", sh)
		}
	}
}

func TestStatsTotalBytesSumsShards(t *testing.T) {
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	for i := 0; i < 100; i++ {
		b.Add("npm", fmt.Sprintf("a-%d", i))
	}
	for i := 0; i < 50; i++ {
		b.Add("PyPI", fmt.Sprintf("b-%d", i))
	}
	f := b.Build()
	var sum uint64
	for _, s := range f.Stats().Shards {
		sum += s.Bytes
	}
	if sum != f.Stats().TotalBytes {
		t.Fatalf("TotalBytes %d != sum %d", f.Stats().TotalBytes, sum)
	}
}

func TestMayContain_ZeroAllocs(t *testing.T) {
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	for i := 0; i < 1000; i++ {
		b.Add("npm", fmt.Sprintf("pkg-%d", i))
	}
	f := b.Build()
	allocs := testing.AllocsPerRun(1000, func() {
		_, _ = f.MayContain("npm", "pkg-500")
	})
	if allocs != 0 {
		t.Fatalf("MayContain allocates %.2f/op (want 0)", allocs)
	}
}
