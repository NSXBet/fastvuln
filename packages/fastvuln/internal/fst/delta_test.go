package fst

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// buildEngineFromShardData assembles an *Engine from an already-built *shardData.
func buildEngineFromShardData(t testing.TB, shard string, data *shardData) *Engine {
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
		ss, err := newShardState(name, s)
		if err != nil {
			t.Fatalf("newShardState %q: %v", name, err)
		}
		state.shards[name] = ss
	}

	e := &Engine{
		cfg: Config{Shards: []string{shard}},
	}
	e.state.Store(state)
	return e
}

// roundTrip packs and unpacks one shard, as the worker does between delta runs.
func roundTrip(t *testing.T, data *shardData) *shardData {
	t.Helper()
	var buf bytes.Buffer
	m := &Manifest{Shards: []string{data.name}, Cursor: time.Now()}
	if err := PackBundle(&buf, m, map[string]*shardData{data.name: data}); err != nil {
		t.Fatalf("PackBundle: %v", err)
	}
	_, shards, err := UnpackBundle(&buf)
	if err != nil {
		t.Fatalf("UnpackBundle: %v", err)
	}
	return shards[data.name]
}

func mustBuild(t *testing.T, shard string, ranges []ExtractedRange) *shardData {
	t.Helper()
	d, err := BuildShardFromRanges(shard, ranges)
	if err != nil {
		t.Fatalf("BuildShardFromRanges: %v", err)
	}
	return d
}

func mustApply(t *testing.T, base *shardData, ids []string, ranges []ExtractedRange, threshold int) *shardData {
	t.Helper()
	d, err := ApplyDelta(base, ids, ranges, threshold)
	if err != nil {
		t.Fatalf("ApplyDelta: %v", err)
	}
	return d
}

// thresholds exercises both delta paths: rows kept in the secondary layer, and
// immediate compaction into a new base.
var thresholds = map[string]int{"secondary": 1000, "compacted": 1}

// The regression this file exists for: a delta carrying a NEW advisory for a
// package must not drop the package's other advisories. The old ApplyDelta
// replaced the whole per-package list with only the delta's ranges, so
// lodash@4.17.20 read as clean the moment any unrelated lodash advisory landed.
func TestDeltaKeepsOtherAdvisoriesOfSamePackage(t *testing.T) {
	base := mustBuild(t, "npm", []ExtractedRange{
		{Pkg: "lodash", Intro: "", Fixed: "4.17.21", Kind: KindFixedExclusive, Adv: "GHSA-old"},
	})
	for name, thr := range thresholds {
		t.Run(name, func(t *testing.T) {
			d := mustApply(t, base, []string{"GHSA-new"}, []ExtractedRange{
				{Pkg: "lodash", Intro: "5.0.0", Fixed: "5.0.1", Kind: KindFixedExclusive, Adv: "GHSA-new"},
			}, thr)
			e := buildEngineFromShardData(t, "npm", d)
			if !e.IsKnownVulnerable("npm", "lodash", "4.17.20") {
				t.Error("lodash@4.17.20 (GHSA-old) reported clean after an unrelated lodash delta")
			}
			if !e.IsKnownVulnerable("npm", "lodash", "5.0.0") {
				t.Error("lodash@5.0.0 (GHSA-new) not reported vulnerable")
			}
			if e.IsKnownVulnerable("npm", "lodash", "4.17.21") {
				t.Error("lodash@4.17.21 (fixed) reported vulnerable")
			}
		})
	}
}

func TestDeltaModifiedAdvisoryReplacesOnlyItsOwnRanges(t *testing.T) {
	base := mustBuild(t, "npm", []ExtractedRange{
		{Pkg: "mypkg", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-MOD"},
		{Pkg: "mypkg", Intro: "3.0.0", Fixed: "4.0.0", Kind: KindFixedExclusive, Adv: "ADV-KEEP"},
	})
	for name, thr := range thresholds {
		t.Run(name, func(t *testing.T) {
			d := mustApply(t, base, []string{"ADV-MOD"}, []ExtractedRange{
				{Pkg: "mypkg", Intro: "5.0.0", Fixed: "6.0.0", Kind: KindFixedExclusive, Adv: "ADV-MOD"},
			}, thr)
			e := buildEngineFromShardData(t, "npm", d)
			for ver, want := range map[string]bool{"1.5.0": false, "3.5.0": true, "5.5.0": true} {
				if got := e.IsKnownVulnerable("npm", "mypkg", ver); got != want {
					t.Errorf("mypkg@%s = %v, want %v", ver, got, want)
				}
			}
		})
	}
}

// An advisory the delta names but brings no ranges for (withdrawn, or no longer
// affecting this shard) is removed from every package it covered — including a
// package that disappears from the advisory without appearing in the delta.
func TestDeltaAdvisoryWithoutRangesIsRemoved(t *testing.T) {
	base := mustBuild(t, "npm", []ExtractedRange{
		{Pkg: "a", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-GONE"},
		{Pkg: "b", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-GONE"},
		{Pkg: "b", Intro: "3.0.0", Fixed: "4.0.0", Kind: KindFixedExclusive, Adv: "ADV-KEEP"},
	})
	for name, thr := range thresholds {
		t.Run(name, func(t *testing.T) {
			d := mustApply(t, base, []string{"ADV-GONE"}, nil, thr)
			e := buildEngineFromShardData(t, "npm", d)
			if e.IsKnownVulnerable("npm", "a", "1.5.0") {
				t.Error("a@1.5.0 still vulnerable after its only advisory was removed")
			}
			if e.IsKnownVulnerable("npm", "b", "1.5.0") {
				t.Error("b@1.5.0 still vulnerable after ADV-GONE was removed")
			}
			if !e.IsKnownVulnerable("npm", "b", "3.5.0") {
				t.Error("b@3.5.0 (ADV-KEEP) lost")
			}
		})
	}
}

func TestDeltaNewPackageAppearsInSecondary(t *testing.T) {
	base := mustBuild(t, "npm", []ExtractedRange{
		{Pkg: "existing-pkg", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-1"},
	})
	d := mustApply(t, base, []string{"ADV-NEW"}, []ExtractedRange{
		{Pkg: "brand-new-pkg", Intro: "3.0.0", Fixed: "4.0.0", Kind: KindFixedExclusive, Adv: "ADV-NEW"},
	}, 1000)

	secondary, err := decodeSecondaryRanges(d.secondaryBin)
	if err != nil {
		t.Fatalf("decodeSecondaryRanges: %v", err)
	}
	if _, ok := secondary["brand-new-pkg"]; !ok {
		t.Error("brand-new-pkg not found in secondary after delta")
	}
	if _, ok := secondary["existing-pkg"]; ok {
		t.Error("existing-pkg dirtied by a delta that never touched it")
	}
	e := buildEngineFromShardData(t, "npm", d)
	if !e.IsKnownVulnerable("npm", "brand-new-pkg", "3.5.0") {
		t.Error("brand-new-pkg@3.5.0 should be vulnerable via secondary")
	}
	if !e.IsKnownVulnerable("npm", "existing-pkg", "1.5.0") {
		t.Error("existing-pkg@1.5.0 should still be vulnerable via base")
	}
}

func TestDeltaCompactionClearsSecondary(t *testing.T) {
	base := mustBuild(t, "npm", []ExtractedRange{
		{Pkg: "pkg-x", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-X"},
	})
	d := mustApply(t, base, []string{"ADV-Y"}, []ExtractedRange{
		{Pkg: "pkg-y", Intro: "3.0.0", Fixed: "4.0.0", Kind: KindFixedExclusive, Adv: "ADV-Y"},
	}, 1)
	if d.meta.SecondaryDirtyPkgs != 0 {
		t.Errorf("SecondaryDirtyPkgs = %d after compaction, want 0", d.meta.SecondaryDirtyPkgs)
	}
	if len(d.secondaryBin) != 0 {
		t.Error("secondaryBin should be empty after compaction")
	}
}

// TestDeltaChainMatchesFullRebuild is the delta path's ground truth: after any
// sequence of deltas (new, modified and removed advisories, chained through a
// pack/unpack round-trip like the worker, compacting or not), the index must
// answer exactly like a full rebuild from the final advisory set.
func TestDeltaChainMatchesFullRebuild(t *testing.T) {
	const shard = "npm"
	pkgs := []string{"a", "b", "c", "d", "e", "@s/f"}
	rng := rand.New(rand.NewSource(7))

	ver := func() string { return fmt.Sprintf("%d.%d.0", rng.Intn(6), rng.Intn(6)) }
	genAdv := func(id string) []ExtractedRange {
		var out []ExtractedRange
		for _, p := range pkgs {
			if rng.Intn(3) != 0 {
				continue
			}
			for n := rng.Intn(2) + 1; n > 0; n-- {
				switch rng.Intn(3) {
				case 0:
					out = append(out, ExtractedRange{Pkg: p, Intro: ver(), Fixed: ver(), Kind: KindFixedExclusive, Adv: id})
				case 1:
					out = append(out, ExtractedRange{Pkg: p, Intro: "", Fixed: ver(), Kind: KindLastAffected, Adv: id})
				default:
					v := ver()
					out = append(out, ExtractedRange{Pkg: p, Intro: v, Fixed: v, Kind: KindPoint, Adv: id})
				}
			}
		}
		return out
	}
	flatten := func(m map[string][]ExtractedRange) []ExtractedRange {
		var out []ExtractedRange
		for _, rs := range m {
			out = append(out, rs...)
		}
		return out
	}

	for trial := 0; trial < 30; trial++ {
		model := map[string][]ExtractedRange{}
		nextID := 0
		newID := func() string { nextID++; return fmt.Sprintf("ADV-%d", nextID) }
		for i := 0; i < 8; i++ {
			id := newID()
			model[id] = genAdv(id)
		}
		data := mustBuild(t, shard, flatten(model))

		for round := 0; round < 6; round++ {
			var ids []string
			var ranges []ExtractedRange
			for i := rng.Intn(4) + 1; i > 0; i-- {
				var id string
				switch op := rng.Intn(3); {
				case op == 0 || len(model) == 0: // brand-new advisory
					id = newID()
				default: // modify or remove an existing one
					for k := range model {
						id = k
						break
					}
				}
				if rng.Intn(4) == 0 {
					delete(model, id) // withdrawn: named, no ranges
				} else {
					model[id] = genAdv(id)
				}
				ids = append(ids, id)
			}
			// A delta carries each advisory's CURRENT ranges once, even if it
			// changed several times inside the window.
			seen := map[string]bool{}
			for _, id := range ids {
				if !seen[id] {
					seen[id] = true
					ranges = append(ranges, model[id]...)
				}
			}
			data = roundTrip(t, mustApply(t, data, ids, ranges, rng.Intn(8)+1))

			got := buildEngineFromShardData(t, shard, data)
			want := buildEngineFromShardData(t, shard, mustBuild(t, shard, flatten(model)))
			for _, p := range append(pkgs, "unknown") {
				for _, v := range []string{"0.0.0", "1.0.0", "2.3.0", "3.0.0", "4.5.0", "5.5.0", "6.0.0"} {
					if g, w := got.IsKnownVulnerable(shard, p, v), want.IsKnownVulnerable(shard, p, v); g != w {
						t.Fatalf("trial %d round %d: %s@%s delta=%v rebuild=%v", trial, round, p, v, g, w)
					}
				}
			}
		}
	}
}

// Replaying an already-applied delta must change nothing, so the worker can
// re-read an overlapping window of OSV's modified feed without harm.
func TestDeltaIsIdempotent(t *testing.T) {
	base := mustBuild(t, "npm", []ExtractedRange{
		{Pkg: "p", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "ADV-1"},
	})
	ids := []string{"ADV-2"}
	delta := []ExtractedRange{{Pkg: "p", Intro: "3.0.0", Fixed: "4.0.0", Kind: KindFixedExclusive, Adv: "ADV-2"}}
	once := roundTrip(t, mustApply(t, base, ids, delta, 1000))
	twice := roundTrip(t, mustApply(t, once, ids, delta, 1000))
	a, b := buildEngineFromShardData(t, "npm", once), buildEngineFromShardData(t, "npm", twice)
	for _, v := range []string{"0.5.0", "1.5.0", "2.5.0", "3.5.0", "4.5.0"} {
		if a.IsKnownVulnerable("npm", "p", v) != b.IsKnownVulnerable("npm", "p", v) {
			t.Errorf("p@%s differs after replaying the same delta", v)
		}
	}
}

func TestEffectiveRangesOverlaysSecondary(t *testing.T) {
	base := mustBuild(t, "npm", []ExtractedRange{
		{Pkg: "a", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "A"},
		{Pkg: "b", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "B"},
	})
	d := roundTrip(t, mustApply(t, base, []string{"B", "C"}, []ExtractedRange{
		{Pkg: "c", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "C"},
	}, 1000))
	got, err := EffectiveRanges(&BuildShardResult{Shard: "npm", Data: d})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range got {
		seen[r.Pkg+"/"+r.Adv] = true
	}
	if len(got) != 2 || !seen["a/A"] || !seen["c/C"] {
		t.Fatalf("EffectiveRanges = %+v, want a/A and c/C (b tombstoned)", got)
	}
}
