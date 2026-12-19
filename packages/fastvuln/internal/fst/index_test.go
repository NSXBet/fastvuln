package fst

import "testing"

// The row ends must stay inside ranges.bin, or the index is refused at load.
func TestLoadPkgIndexChecksRangesSize(t *testing.T) {
	trie, order, err := buildPkgIndex([]string{"b", "a"})
	if err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 {
		t.Fatalf("order %v", order)
	}
	b, err := encodePkgIndex(trie, []uint64{3, 7})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadPkgIndex(b, 7); err != nil {
		t.Errorf("rows that fit: %v", err)
	}
	if _, err := loadPkgIndex(b, 6); err == nil {
		t.Error("loaded rows that end past ranges.bin")
	}
	// Ends near 1<<63 would overflow int where compaction slices ranges.bin.
	huge, err := encodePkgIndex(trie, []uint64{1 << 63, 1 << 63})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadPkgIndex(huge, 7); err == nil {
		t.Error("loaded rows that end at 1<<63")
	}
}
