package filter_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/NSXBet/fastvuln/filter"
)

func TestAddKeysPreservesMembershipAndCountsNew(t *testing.T) {
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	for i := 0; i < 100; i++ {
		b.Add("npm", fmt.Sprintf("pkg-%d", i))
	}
	f := b.Build()

	// Mix of brand-new keys and one already present.
	added, err := f.AddKeys("npm", []string{"new-a", "new-b", "pkg-0", "new-c"})
	if err != nil {
		t.Fatal(err)
	}
	if added != 3 {
		t.Fatalf("added=%d, want 3 (pkg-0 already present)", added)
	}

	// Original keys still found (no false negatives introduced).
	for i := 0; i < 100; i++ {
		got, err := f.MayContain("npm", fmt.Sprintf("pkg-%d", i))
		if err != nil || !got {
			t.Fatalf("pkg-%d lost after AddKeys: got=%v err=%v", i, got, err)
		}
	}
	// New keys now found.
	for _, k := range []string{"new-a", "new-b", "new-c"} {
		got, err := f.MayContain("npm", k)
		if err != nil || !got {
			t.Fatalf("%s not found after AddKeys: got=%v err=%v", k, got, err)
		}
	}
	// EntryCount reflects the genuinely-new keys.
	if got := f.Stats().Shards["npm"].EntryCount; got != 103 {
		t.Fatalf("EntryCount=%d, want 103", got)
	}
}

func TestAddKeysUnknownShard(t *testing.T) {
	f := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001}).Build()
	_, err := f.AddKeys("does-not-exist", []string{"x"})
	if !errors.Is(err, filter.ErrShardNotLoaded) {
		t.Fatalf("want ErrShardNotLoaded, got %v", err)
	}
}

func TestCursorRoundTripsThroughSnapshot(t *testing.T) {
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	b.Add("npm", "lodash")
	f := b.Build()

	if got := f.ProvenanceCursor("npm"); got != "" {
		t.Fatalf("fresh cursor=%q, want empty", got)
	}
	f.SetProvenanceCursor("npm", "2026-05-30T12:00:00Z")
	added, err := f.AddKeys("npm", []string{"left-pad"})
	if err != nil || added != 1 {
		t.Fatalf("AddKeys: added=%d err=%v", added, err)
	}

	var buf bytes.Buffer
	if _, err := f.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	g, err := filter.ReadFrom(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := g.ProvenanceCursor("npm"); got != "2026-05-30T12:00:00Z" {
		t.Fatalf("cursor lost through snapshot: %q", got)
	}
	for _, k := range []string{"lodash", "left-pad"} {
		got, err := g.MayContain("npm", k)
		if err != nil || !got {
			t.Fatalf("%s lost through snapshot: got=%v err=%v", k, got, err)
		}
	}
}
