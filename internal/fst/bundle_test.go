package fst

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Compaction carries AdvisoryCount forward from the previous base, so it stops
// matching the rebuilt advisories.dict once a delta adds advisories. Sizing the
// dict by that field on unpack dropped the identity of every new advisory.
func TestBundleRoundTripKeepsAdvisoryIDsAfterCompaction(t *testing.T) {
	base, err := BuildShardFromRanges("npm", []ExtractedRange{
		{Pkg: "a", Intro: "1.0.0", Fixed: "2.0.0", Adv: "ADV-A"},
	})
	if err != nil {
		t.Fatal(err)
	}
	base.meta.AdvisoryCount = 1
	compacted, err := compact(base, map[string][]ExtractedRange{
		"b": {{Pkg: "b", Intro: "1.0.0", Fixed: "2.0.0", Adv: "ADV-B"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := PackBundle(&buf, &Manifest{Shards: []string{"npm"}, Cursor: time.Now()}, map[string]*shardData{"npm": compacted}); err != nil {
		t.Fatal(err)
	}
	_, shards, err := UnpackBundle(&buf)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for i := 0; i < shards["npm"].meta.AdvisoryDictSize; i++ {
		got[shards["npm"].advDict.Lookup(i)] = ""
	}
	for _, want := range []string{"ADV-A", "ADV-B"} {
		if _, ok := got[want]; !ok {
			t.Errorf("advisory %s missing from unpacked dictionary (have %v)", want, got)
		}
	}
}

func TestDecodeFrontCodedBinaryRejectsWrongSize(t *testing.T) {
	body, anchors := buildFrontCodedDict([]string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, 8)
	bin := encodeFrontCodedBinary(body, anchors)
	if _, err := decodeFrontCodedBinary(bin, 9, 8); err != nil {
		t.Fatalf("correct size rejected: %v", err)
	}
	if _, err := decodeFrontCodedBinary(bin, 1, 8); err == nil {
		t.Fatal("dictionary of 9 entries accepted as 1")
	}
}

func writeBundle(t *testing.T, dir, shard string, data *shardData, cursor time.Time) string {
	t.Helper()
	m := &Manifest{Shards: []string{shard}, BuiltAt: time.Now()}
	m.SetCursor(shard, cursor)
	var buf bytes.Buffer
	if err := PackBundle(&buf, m, map[string]*shardData{shard: data}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "bundle.tar")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
