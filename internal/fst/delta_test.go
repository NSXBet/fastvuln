package fst

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/blevesearch/vellum"
)

// buildEngineFromShardData assembles an *Engine from an already-built *shardData.
func buildEngineFromShardData(t *testing.T, shard string, data *shardData) *Engine {
	t.Helper()

	manifest := &Manifest{
		Shards:  []string{shard},
		BuiltAt: time.Now(),
		Cursor:  time.Now(),
	}

	var buf bytes.Buffer
	if err := PackBundle(&buf, manifest, map[string]*shardData{shard: data}); err != nil {
		t.Fatalf("PackBundle: %v", err)
	}

	manifest2, shards, err := UnpackBundle(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("UnpackBundle: %v", err)
	}

	state := &engineState{shards: make(map[string]*shardState)}
	for _, name := range manifest2.Shards {
		s := shards[name]
		f, err := vellum.Load(s.fstBytes)
		if err != nil {
			t.Fatalf("vellum.Load shard %q: %v", name, err)
		}

		var secondary map[string][]ExtractedRange
		if len(s.secondaryBin) > 0 {
			secondary, err = decodeSecondaryRanges(s.secondaryBin)
			if err != nil {
				t.Fatalf("decodeSecondaryRanges: %v", err)
			}
		}

		state.shards[name] = &shardState{
			fst:       f,
			fstBytes:  s.fstBytes,
			blob:      s.rangesBlob,
			verDict:   s.verDict,
			advDict:   s.advDict,
			secondary: secondary,
			shard:     name,
		}
	}

	e := &Engine{
		cfg: Config{Shards: []string{shard}},
	}
	e.state.Store(state)
	return e
}

// TestDeltaRoundTrip checks that A (built from scratch with all ranges) and
// B (built from base, delta applied, then compacted) agree on 1000 random probes.
func TestDeltaRoundTrip(t *testing.T) {
	const shard = "npm"

	baseRanges := []ExtractedRange{
		{Pkg: "react", Intro: "16.0.0", Fixed: "17.0.0", Kind: KindFixedExclusive, Adv: "ADV-R1"},
		{Pkg: "lodash", Intro: "1.0.0", Fixed: "4.17.21", Kind: KindFixedExclusive, Adv: "ADV-L1"},
		{Pkg: "express", Intro: "3.0.0", Fixed: "4.0.0", Kind: KindFixedExclusive, Adv: "ADV-E1"},
	}
	deltaRanges := []ExtractedRange{
		{Pkg: "express", Intro: "4.5.0", Fixed: "5.0.0", Kind: KindFixedExclusive, Adv: "ADV-E2"},
		{Pkg: "axios", Intro: "0.1.0", Fixed: "1.0.0", Kind: KindFixedExclusive, Adv: "ADV-A1"},
	}

	// A: built from scratch with all ranges.
	allRanges := append(baseRanges, deltaRanges...)
	// express in deltaRanges replaces the express range from baseRanges for the delta path,
	// but for A we want both express ranges. Adjust: delta replaces, so A should model the
	// same: base express ranges replaced by delta express ranges. So A = non-express base + delta.
	var aRanges []ExtractedRange
	for _, r := range baseRanges {
		if r.Pkg != "express" {
			aRanges = append(aRanges, r)
		}
	}
	aRanges = append(aRanges, deltaRanges...)
	_ = allRanges

	dataA, err := BuildShardFromRanges(shard, aRanges)
	if err != nil {
		t.Fatalf("BuildShardFromRanges A: %v", err)
	}
	engineA := buildEngineFromShardData(t, shard, dataA)

	// B: build from base, apply delta with threshold=1 to force immediate compaction.
	dataBase, err := BuildShardFromRanges(shard, baseRanges)
	if err != nil {
		t.Fatalf("BuildShardFromRanges base: %v", err)
	}
	dataB, err := ApplyDelta(dataBase, deltaRanges, 1)
	if err != nil {
		t.Fatalf("ApplyDelta: %v", err)
	}
	engineB := buildEngineFromShardData(t, shard, dataB)

	// 1000 random probes must agree.
	rng := rand.New(rand.NewSource(99))
	pkgs := []string{"react", "lodash", "express", "axios", "unknown-pkg"}
	for i := 0; i < 1000; i++ {
		pkg := pkgs[rng.Intn(len(pkgs))]
		major := rng.Intn(20)
		minor := rng.Intn(20)
		patch := rng.Intn(20)
		version := fmt.Sprintf("%d.%d.%d", major, minor, patch)

		wantA := engineA.IsKnownVulnerable(shard, pkg, version)
		gotB := engineB.IsKnownVulnerable(shard, pkg, version)
		if wantA != gotB {
			t.Errorf("probe %d: IsKnownVulnerable(%q, %q) A=%v B=%v", i, pkg, version, wantA, gotB)
		}
	}
}

func TestDeltaNewPackageAppearsInSecondary(t *testing.T) {
	const shard = "npm"

	baseRanges := []ExtractedRange{
		{Pkg: "existing-pkg", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-1"},
	}
	dataBase, err := BuildShardFromRanges(shard, baseRanges)
	if err != nil {
		t.Fatalf("BuildShardFromRanges: %v", err)
	}

	deltaRanges := []ExtractedRange{
		{Pkg: "brand-new-pkg", Intro: "3.0.0", Fixed: "4.0.0", Kind: KindFixedExclusive, Adv: "ADV-NEW"},
	}
	// Use a high threshold so we stay in secondary (not compacted).
	dataAfterDelta, err := ApplyDelta(dataBase, deltaRanges, 1000)
	if err != nil {
		t.Fatalf("ApplyDelta: %v", err)
	}

	// The new package should be in secondary.
	secondary, err := decodeSecondaryRanges(dataAfterDelta.secondaryBin)
	if err != nil {
		t.Fatalf("decodeSecondaryRanges: %v", err)
	}
	if _, ok := secondary["brand-new-pkg"]; !ok {
		t.Error("brand-new-pkg not found in secondary after delta")
	}

	// Build engine and verify lookup works via secondary.
	e := buildEngineFromShardData(t, shard, dataAfterDelta)
	if !e.IsKnownVulnerable(shard, "brand-new-pkg", "3.5.0") {
		t.Error("brand-new-pkg@3.5.0 should be vulnerable via secondary")
	}
}

func TestDeltaExistingPackageSecondaryReplaces(t *testing.T) {
	const shard = "npm"

	baseRanges := []ExtractedRange{
		{Pkg: "mypkg", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-OLD"},
	}
	dataBase, err := BuildShardFromRanges(shard, baseRanges)
	if err != nil {
		t.Fatalf("BuildShardFromRanges: %v", err)
	}

	// Delta replaces mypkg's range with a different one.
	deltaRanges := []ExtractedRange{
		{Pkg: "mypkg", Intro: "5.0.0", Fixed: "6.0.0", Kind: KindFixedExclusive, Adv: "ADV-NEW"},
	}
	dataAfterDelta, err := ApplyDelta(dataBase, deltaRanges, 1000)
	if err != nil {
		t.Fatalf("ApplyDelta: %v", err)
	}

	e := buildEngineFromShardData(t, shard, dataAfterDelta)
	// Old range should no longer be authoritative (secondary takes precedence).
	if e.IsKnownVulnerable(shard, "mypkg", "1.5.0") {
		t.Error("mypkg@1.5.0 should NOT be vulnerable after secondary replaces base")
	}
	// New range should be active.
	if !e.IsKnownVulnerable(shard, "mypkg", "5.5.0") {
		t.Error("mypkg@5.5.0 should be vulnerable via secondary")
	}
}

func TestDeltaCompactionClearsSecondary(t *testing.T) {
	const shard = "npm"

	baseRanges := []ExtractedRange{
		{Pkg: "pkg-x", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-X"},
	}
	dataBase, err := BuildShardFromRanges(shard, baseRanges)
	if err != nil {
		t.Fatalf("BuildShardFromRanges: %v", err)
	}

	deltaRanges := []ExtractedRange{
		{Pkg: "pkg-y", Intro: "3.0.0", Fixed: "4.0.0", Kind: KindFixedExclusive, Adv: "ADV-Y"},
	}
	// threshold=1 forces immediate compaction.
	dataCompacted, err := ApplyDelta(dataBase, deltaRanges, 1)
	if err != nil {
		t.Fatalf("ApplyDelta: %v", err)
	}

	if dataCompacted.meta.SecondaryDirtyPkgs != 0 {
		t.Errorf("SecondaryDirtyPkgs = %d after compaction, want 0", dataCompacted.meta.SecondaryDirtyPkgs)
	}
	if len(dataCompacted.secondaryBin) != 0 {
		t.Error("secondaryBin should be empty after compaction")
	}
}
