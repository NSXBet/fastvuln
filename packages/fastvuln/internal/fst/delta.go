package fst

import (
	"errors"
	"fmt"

	"github.com/blevesearch/vellum"
)

// ApplyDeltaToResult applies a delta to a BuildShardResult (worker-facing helper).
// advisoryIDs names every advisory the delta covers; see ApplyDelta.
func ApplyDeltaToResult(result *BuildShardResult, advisoryIDs []string, modified []ExtractedRange, threshold int) (*BuildShardResult, error) {
	newData, err := ApplyDelta(result.Data, advisoryIDs, modified, threshold)
	if err != nil {
		return nil, err
	}
	return &BuildShardResult{Shard: result.Shard, Data: newData}, nil
}

// DefaultCompactionThreshold is the number of dirty pkgs in the secondary
// before ApplyDelta triggers a full base compaction (Decision #11).
const DefaultCompactionThreshold = 2000

// ApplyDelta applies a set of changed advisories to the existing shardData,
// updating the secondary LSM layer. When the secondary grows beyond
// compactionThreshold dirty pkgs, it merges base + secondary into a new base.
//
// The unit of change is the ADVISORY, not the package. advisoryIDs lists every
// advisory the delta covers and modified carries their current ranges; for each
// of them, whatever ranges the index held before are replaced by the new ones.
// Every other advisory's ranges are left untouched — a package with ten
// advisories that gets an eleventh keeps all eleven. An advisory listed in
// advisoryIDs with no ranges in modified (withdrawn, or no longer affecting this
// shard) is removed from every package it used to cover.
//
// Because each secondary row is the package's full post-delta range list, the
// operation is idempotent: re-applying an advisory already applied is a no-op,
// so a caller can safely replay an overlapping window of OSV's modified feed.
func ApplyDelta(existing *shardData, advisoryIDs []string, modified []ExtractedRange, compactionThreshold int) (*shardData, error) {
	if compactionThreshold <= 0 {
		compactionThreshold = DefaultCompactionThreshold
	}

	secondary := map[string][]ExtractedRange{}
	if len(existing.secondaryBin) > 0 {
		m, err := decodeSecondaryRanges(existing.secondaryBin)
		if err != nil {
			return nil, fmt.Errorf("fst: decode secondary: %w", err)
		}
		secondary = m
	}

	touched := make(map[string]struct{}, len(advisoryIDs))
	for _, id := range advisoryIDs {
		touched[id] = struct{}{}
	}
	newByPkg := map[string][]ExtractedRange{}
	for _, r := range modified {
		touched[r.Adv] = struct{}{}
		newByPkg[r.Pkg] = append(newByPkg[r.Pkg], r)
	}
	if len(touched) == 0 {
		return existing, nil
	}

	// The authoritative range list per package: base, overridden wholesale by
	// any secondary row (the same precedence the engine applies at lookup).
	current, err := decodeAllBaseRanges(existing)
	if err != nil {
		return nil, fmt.Errorf("fst: decode base: %w", err)
	}
	byPkg := map[string][]ExtractedRange{}
	for _, r := range current {
		byPkg[r.Pkg] = append(byPkg[r.Pkg], r)
	}
	for pkg, rs := range secondary {
		byPkg[pkg] = rs
	}

	// A package's list changes if it held a range of a touched advisory or the
	// delta brings it new ranges.
	dirty := map[string]struct{}{}
	for pkg, rs := range byPkg {
		for _, r := range rs {
			if _, ok := touched[r.Adv]; ok {
				dirty[pkg] = struct{}{}
				break
			}
		}
	}
	for pkg := range newByPkg {
		dirty[pkg] = struct{}{}
	}

	for pkg := range dirty {
		kept := make([]ExtractedRange, 0, len(byPkg[pkg])+len(newByPkg[pkg]))
		for _, r := range byPkg[pkg] {
			if _, ok := touched[r.Adv]; !ok {
				kept = append(kept, r)
			}
		}
		// An empty list is a tombstone: the engine treats a present secondary
		// row as authoritative, so it masks the base's stale ranges.
		secondary[pkg] = append(kept, newByPkg[pkg]...)
	}

	if len(secondary) >= compactionThreshold {
		return compact(existing, secondary)
	}

	bin, err := encodeSecondaryRanges(secondary)
	if err != nil {
		return nil, fmt.Errorf("fst: encode secondary: %w", err)
	}
	out := *existing
	out.secondaryBin = bin
	out.meta.SecondaryDirtyPkgs = len(secondary)
	return &out, nil
}

// compact merges the base FST+blob with the secondary into a freshly-built shardData.
func compact(base *shardData, secondary map[string][]ExtractedRange) (*shardData, error) {
	baseRanges, err := decodeAllBaseRanges(base)
	if err != nil {
		return nil, fmt.Errorf("fst: compact decode base: %w", err)
	}

	// Build a per-pkg map from base ranges, then overlay with secondary.
	byPkg := map[string][]ExtractedRange{}
	for _, r := range baseRanges {
		byPkg[r.Pkg] = append(byPkg[r.Pkg], r)
	}
	for pkg, ranges := range secondary {
		byPkg[pkg] = ranges // secondary wins (full post-delta list per pkg)
	}

	allRanges := make([]ExtractedRange, 0, len(baseRanges)+len(secondary)*3)
	for _, ranges := range byPkg {
		allRanges = append(allRanges, ranges...)
	}

	result, err := BuildShardFromRanges(base.name, allRanges)
	if err != nil {
		return nil, fmt.Errorf("fst: compact build: %w", err)
	}
	result.meta.AdvisoryCount = base.meta.AdvisoryCount
	result.meta.Provenance = base.meta.Provenance
	result.meta.AdvisoriesWithRanges = base.meta.AdvisoriesWithRanges
	result.meta.CoveragePct = base.meta.CoveragePct
	result.meta.SecondaryDirtyPkgs = 0
	return result, nil
}

// decodeAllBaseRanges reconstructs []ExtractedRange from the FST+blob+dicts.
//
// Any inconsistency is an error, never a skipped row: compaction rebuilds the
// base from this output, so a silently dropped row would become a permanent
// false negative in every bundle published after it.
func decodeAllBaseRanges(sd *shardData) ([]ExtractedRange, error) {
	if len(sd.fstBytes) == 0 {
		return nil, nil
	}
	if sd.verDict == nil || sd.advDict == nil {
		return nil, fmt.Errorf("fst: shard %q has an FST but no dictionaries", sd.name)
	}
	f, err := vellum.Load(sd.fstBytes)
	if err != nil {
		return nil, err
	}
	var result []ExtractedRange
	// One AdvisoryMeta per advisory, shared by its ranges, so compaction
	// carries it into the rebuilt base.
	metas := map[uint32]*AdvisoryMeta{}
	metaFor := func(advID uint32) (*AdvisoryMeta, error) {
		if m, ok := metas[advID]; ok {
			return m, nil
		}
		m, ok := sd.advMeta.get(int(advID))
		if !ok {
			return nil, fmt.Errorf("fst: shard %q: advisory id %d has no readable metadata", sd.name, advID)
		}
		metas[advID] = &m
		return &m, nil
	}
	iter, err := f.Iterator(nil, nil)
	for err == nil {
		pkgBytes, val := iter.Current()
		pkg := string(pkgBytes)
		offset := val >> 24
		length := val & 0xFFFFFF
		if int(offset)+int(length) > len(sd.rangesBlob) {
			return nil, fmt.Errorf("fst: pkg %q: row [%d,+%d) outside ranges blob (%d bytes)", pkg, offset, length, len(sd.rangesBlob))
		}
		rows, decErr := DecodeRanges(sd.rangesBlob[offset : offset+length])
		if decErr != nil {
			return nil, fmt.Errorf("fst: pkg %q: %w", pkg, decErr)
		}
		for _, r := range rows {
			var intro, fixed string
			if r.IntroID > 0 {
				intro = sd.verDict.Lookup(int(r.IntroID) - 1)
			}
			if r.FixID > 0 {
				fixed = sd.verDict.Lookup(int(r.FixID) - 1)
			}
			adv := sd.advDict.Lookup(int(r.AdvID))
			if adv == "" {
				return nil, fmt.Errorf("fst: pkg %q: advisory id %d not in dictionary", pkg, r.AdvID)
			}
			meta, err := metaFor(r.AdvID)
			if err != nil {
				return nil, err
			}
			result = append(result, ExtractedRange{
				Pkg:   pkg,
				Intro: intro,
				Fixed: fixed,
				Kind:  r.Kind,
				Adv:   adv,
				Meta:  meta,
			})
		}
		err = iter.Next()
	}
	if !errors.Is(err, vellum.ErrIteratorDone) {
		return nil, fmt.Errorf("fst: iterate base: %w", err)
	}
	return result, nil
}

// EffectiveRanges returns every range a shard answers with: the base, with
// each package that has a secondary row replaced by that row (a tombstone
// removes the package). It is what lookups see, so it is what the worker's
// safety checks compare.
func EffectiveRanges(r *BuildShardResult) ([]ExtractedRange, error) {
	base, err := decodeAllBaseRanges(r.Data)
	if err != nil {
		return nil, err
	}
	if len(r.Data.secondaryBin) == 0 {
		return base, nil
	}
	secondary, err := decodeSecondaryRanges(r.Data.secondaryBin)
	if err != nil {
		return nil, fmt.Errorf("fst: decode secondary: %w", err)
	}
	out := make([]ExtractedRange, 0, len(base))
	for _, x := range base {
		if _, masked := secondary[x.Pkg]; !masked {
			out = append(out, x)
		}
	}
	for _, rs := range secondary {
		out = append(out, rs...)
	}
	return out, nil
}
