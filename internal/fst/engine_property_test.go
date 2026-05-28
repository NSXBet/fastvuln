package fst

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/blevesearch/vellum"
)

func makeTestEngine(t *testing.T, shard string, ranges []ExtractedRange) *Engine {
	t.Helper()
	data, err := BuildShardFromRanges(shard, ranges)
	if err != nil {
		t.Fatalf("BuildShardFromRanges: %v", err)
	}

	manifest := &Manifest{
		Shards:  []string{shard},
		BuiltAt: time.Now(),
		Cursor:  time.Now(),
	}
	manifest.ShardMeta = map[string]ShardMeta{shard: data.meta}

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
		state.shards[name] = &shardState{
			fst:      f,
			fstBytes: s.fstBytes,
			blob:     s.rangesBlob,
			verDict:  s.verDict,
			advDict:  s.advDict,
			shard:    name,
		}
	}

	e := &Engine{
		cfg:    Config{Shards: []string{shard}},
		logger: nil,
	}
	e.state.Store(state)
	return e
}

func assertVulnerable(t *testing.T, e *Engine, shard, pkg, version string, want bool) {
	t.Helper()
	got := e.IsKnownVulnerable(shard, pkg, version)
	if got != want {
		t.Errorf("IsKnownVulnerable(%q, %q, %q) = %v, want %v", shard, pkg, version, got, want)
	}
}

func TestIsKnownVulnerable_BoundedRange(t *testing.T) {
	ranges := []ExtractedRange{
		{Pkg: "pkg-a", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-1"},
	}
	e := makeTestEngine(t, "npm", ranges)

	assertVulnerable(t, e, "npm", "pkg-a", "1.5.0", true)
	assertVulnerable(t, e, "npm", "pkg-a", "1.0.0", true)  // inclusive lower bound
	assertVulnerable(t, e, "npm", "pkg-a", "2.0.0", false) // exclusive upper bound
	assertVulnerable(t, e, "npm", "pkg-a", "2.0.1", false)
	assertVulnerable(t, e, "npm", "pkg-a", "0.9.0", false)
}

func TestIsKnownVulnerable_OpenEndedRange(t *testing.T) {
	ranges := []ExtractedRange{
		{Pkg: "pkg-b", Intro: "1.0.0", Fixed: "", Kind: KindFixedExclusive, Adv: "ADV-2"},
	}
	e := makeTestEngine(t, "npm", ranges)

	assertVulnerable(t, e, "npm", "pkg-b", "1.0.0", true)
	assertVulnerable(t, e, "npm", "pkg-b", "999.0.0", true)
	assertVulnerable(t, e, "npm", "pkg-b", "0.9.9", false)
}

func TestIsKnownVulnerable_LastAffectedInclusive(t *testing.T) {
	ranges := []ExtractedRange{
		{Pkg: "pkg-c", Intro: "1.0.0", Fixed: "1.9.9", Kind: KindLastAffected, Adv: "ADV-3"},
	}
	e := makeTestEngine(t, "npm", ranges)

	assertVulnerable(t, e, "npm", "pkg-c", "1.9.9", true)  // at last_affected, inclusive
	assertVulnerable(t, e, "npm", "pkg-c", "2.0.0", false) // above
}

func TestIsKnownVulnerable_PointRange(t *testing.T) {
	ranges := []ExtractedRange{
		{Pkg: "pkg-d", Intro: "3.2.1", Fixed: "3.2.1", Kind: KindPoint, Adv: "ADV-4"},
	}
	e := makeTestEngine(t, "npm", ranges)

	assertVulnerable(t, e, "npm", "pkg-d", "3.2.1", true)
	assertVulnerable(t, e, "npm", "pkg-d", "3.2.2", false)
	assertVulnerable(t, e, "npm", "pkg-d", "3.2.0", false)
}

func TestIsKnownVulnerable_UnknownPackage(t *testing.T) {
	ranges := []ExtractedRange{
		{Pkg: "known-pkg", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-5"},
	}
	e := makeTestEngine(t, "npm", ranges)

	assertVulnerable(t, e, "npm", "unknown-pkg", "1.5.0", false)
}

func TestIsKnownVulnerable_UnknownShard(t *testing.T) {
	ranges := []ExtractedRange{
		{Pkg: "pkg-e", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-6"},
	}
	e := makeTestEngine(t, "npm", ranges)

	assertVulnerable(t, e, "pypi", "pkg-e", "1.5.0", false)
}

func TestIsKnownVulnerable_PreReleaseOrdering(t *testing.T) {
	ranges := []ExtractedRange{
		{Pkg: "pkg-f", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-7"},
	}
	e := makeTestEngine(t, "npm", ranges)

	// 1.0.0-alpha < 1.0.0, so below intro → false
	assertVulnerable(t, e, "npm", "pkg-f", "1.0.0-alpha", false)
	// 1.5.0-beta is inside [1.0.0, 2.0.0) → true
	assertVulnerable(t, e, "npm", "pkg-f", "1.5.0-beta", true)
}

func TestIsKnownVulnerable_MultipleRanges(t *testing.T) {
	ranges := []ExtractedRange{
		{Pkg: "express", Intro: "3.0.0", Fixed: "4.0.0", Kind: KindFixedExclusive, Adv: "ADV-8"},
		{Pkg: "express", Intro: "4.5.0", Fixed: "5.0.0", Kind: KindFixedExclusive, Adv: "ADV-9"},
	}
	e := makeTestEngine(t, "npm", ranges)

	assertVulnerable(t, e, "npm", "express", "3.5.0", true)
	assertVulnerable(t, e, "npm", "express", "4.2.0", false) // between the two ranges
	assertVulnerable(t, e, "npm", "express", "4.8.0", true)
}

func TestIsKnownVulnerable_1000RandomMisses(t *testing.T) {
	// Build engine with a handful of known packages/ranges.
	ranges := []ExtractedRange{
		{Pkg: "lodash", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-10"},
		{Pkg: "express", Intro: "3.0.0", Fixed: "4.0.0", Kind: KindFixedExclusive, Adv: "ADV-11"},
	}
	e := makeTestEngine(t, "npm", ranges)

	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 1000; i++ {
		pkg := fmt.Sprintf("unknown-pkg-%d", rng.Intn(10000))
		major := rng.Intn(100)
		minor := rng.Intn(100)
		patch := rng.Intn(100)
		version := fmt.Sprintf("%d.%d.%d", major, minor, patch)
		got := e.IsKnownVulnerable("npm", pkg, version)
		if got {
			t.Errorf("IsKnownVulnerable(npm, %q, %q) = true for unknown package", pkg, version)
		}
	}
}
