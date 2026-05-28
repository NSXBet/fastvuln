package fst

import (
	"fmt"

	"github.com/blevesearch/vellum"
)

// ApplyDeltaToResult applies delta ranges to a BuildShardResult (worker-facing helper).
func ApplyDeltaToResult(result *BuildShardResult, modified []ExtractedRange, threshold int) (*BuildShardResult, error) {
	newData, err := ApplyDelta(result.Data, modified, threshold)
	if err != nil {
		return nil, err
	}
	return &BuildShardResult{Shard: result.Shard, Data: newData}, nil
}

// DefaultCompactionThreshold is the number of dirty pkgs in the secondary
// before ApplyDelta triggers a full base compaction (Decision #11).
const DefaultCompactionThreshold = 2000

// ApplyDelta applies incremental ranges for modified packages to the existing
// shardData, updating the secondary LSM layer. When the secondary grows beyond
// compactionThreshold dirty pkgs, it merges base + secondary into a new base.
func ApplyDelta(existing *shardData, modified []ExtractedRange, compactionThreshold int) (*shardData, error) {
	if compactionThreshold <= 0 {
		compactionThreshold = DefaultCompactionThreshold
	}

	// Decode existing secondary.
	secondary := map[string][]ExtractedRange{}
	if len(existing.secondaryBin) > 0 {
		m, err := decodeSecondaryRanges(existing.secondaryBin)
		if err != nil {
			return nil, fmt.Errorf("fst: decode secondary: %w", err)
		}
		secondary = m
	}

	// Group modified ranges by pkg; re-emit the full list per pkg.
	byPkg := map[string][]ExtractedRange{}
	for _, r := range modified {
		byPkg[r.Pkg] = append(byPkg[r.Pkg], r)
	}
	for pkg, ranges := range byPkg {
		secondary[pkg] = ranges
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
		byPkg[pkg] = ranges // secondary wins (full re-emission per pkg)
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
	result.meta.AdvisoriesWithRanges = base.meta.AdvisoriesWithRanges
	result.meta.CoveragePct = base.meta.CoveragePct
	result.meta.SecondaryDirtyPkgs = 0
	return result, nil
}

// decodeAllBaseRanges reconstructs []ExtractedRange from the FST+blob+dicts.
func decodeAllBaseRanges(sd *shardData) ([]ExtractedRange, error) {
	if len(sd.fstBytes) == 0 || sd.verDict == nil || sd.advDict == nil {
		return nil, nil
	}
	f, err := vellum.Load(sd.fstBytes)
	if err != nil {
		return nil, err
	}
	var result []ExtractedRange
	iter, err := f.Iterator(nil, nil)
	for err == nil {
		pkgBytes, val := iter.Current()
		pkg := string(pkgBytes)
		offset := val >> 24
		length := val & 0xFFFFFF
		if int(offset)+int(length) <= len(sd.rangesBlob) {
			row := sd.rangesBlob[offset : offset+length]
			rows, decErr := DecodeRanges(row)
			if decErr == nil {
				for _, r := range rows {
					var intro, fixed, adv string
					if r.IntroID > 0 {
						intro = sd.verDict.Lookup(int(r.IntroID) - 1)
					}
					if r.FixID > 0 {
						fixed = sd.verDict.Lookup(int(r.FixID) - 1)
					}
					adv = sd.advDict.Lookup(int(r.AdvID))
					result = append(result, ExtractedRange{
						Pkg:   pkg,
						Intro: intro,
						Fixed: fixed,
						Kind:  r.Kind,
						Adv:   adv,
					})
				}
			}
		}
		err = iter.Next()
	}
	return result, nil
}
