package fst

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/blevesearch/vellum"
)

// OSVRecord is the subset of an OSV advisory the builder consumes. The full
// schema has many fields the FST POC ignores.
type OSVRecord struct {
	ID       string `json:"id"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Versions []string `json:"versions,omitempty"`
	} `json:"affected"`
}

// AdvisoryPair is one (advisory_id, pkg, version) row materialized from
// OSV `affected[].versions[]`.
type AdvisoryPair struct {
	AdvisoryID string `json:"id"`
	Package    string `json:"pkg"`
	Version    string `json:"version"`
}

// BuildShardResult holds everything PackBundle needs for one shard.
type BuildShardResult struct {
	Shard string
	Data  *shardData
}

// BuildShardFromZip materializes a shard's FST from an OSV `all.zip` body.
// Only `affected[]` entries whose ecosystem matches `shard` (or has a
// colon-delimited variant prefix like "Debian:11" when shard="Debian") are
// considered. Range-only advisories (no enumerated versions[]) are counted
// in meta.SkippedRanges and skipped — see FST-POC-PLAN decision #3.
func BuildShardFromZip(shard string, allZip []byte) (*BuildShardResult, error) {
	zr, err := zip.NewReader(bytes.NewReader(allZip), int64(len(allZip)))
	if err != nil {
		return nil, fmt.Errorf("fst: open zip: %w", err)
	}

	pairs, advisoryCount, skipped, err := extractPairsFromZip(zr, shard)
	if err != nil {
		return nil, err
	}

	// Deduplicate composite keys and sort (vellum requires sorted input).
	keySet := make(map[string]struct{}, len(pairs))
	for _, p := range pairs {
		keySet[string(CompositeKey(p.Package, p.Version))] = struct{}{}
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	fstBytes, err := buildFST(keys)
	if err != nil {
		return nil, err
	}

	advisoriesJSON, err := json.Marshal(groupByAdvisory(pairs))
	if err != nil {
		return nil, fmt.Errorf("fst: marshal advisories: %w", err)
	}
	advisoriesGZ, err := gzipBytes(advisoriesJSON)
	if err != nil {
		return nil, fmt.Errorf("fst: gzip advisories: %w", err)
	}

	return &BuildShardResult{
		Shard: shard,
		Data: &shardData{
			name:          shard,
			fstBytes:      fstBytes,
			advisoriesGZ:  advisoriesGZ,
			secondaryJSON: nil,
			meta: ShardMeta{
				AdvisoryCount:    advisoryCount,
				PkgVersionPairs:  len(keys),
				SkippedRanges:    skipped,
				SecondaryEntries: 0,
			},
		},
	}, nil
}

// BuildShardFromPairs is the in-memory equivalent of BuildShardFromZip — used
// by tests and the delta-compaction path.
func BuildShardFromPairs(shard string, pairs []AdvisoryPair) (*shardData, error) {
	keySet := make(map[string]struct{}, len(pairs))
	for _, p := range pairs {
		keySet[string(CompositeKey(p.Package, p.Version))] = struct{}{}
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	fstBytes, err := buildFST(keys)
	if err != nil {
		return nil, err
	}
	advisoriesJSON, err := json.Marshal(groupByAdvisory(pairs))
	if err != nil {
		return nil, err
	}
	advisoriesGZ, err := gzipBytes(advisoriesJSON)
	if err != nil {
		return nil, err
	}
	advisoryIDs := map[string]struct{}{}
	for _, p := range pairs {
		if p.AdvisoryID != "" {
			advisoryIDs[p.AdvisoryID] = struct{}{}
		}
	}
	return &shardData{
		name:         shard,
		fstBytes:     fstBytes,
		advisoriesGZ: advisoriesGZ,
		meta: ShardMeta{
			AdvisoryCount:   len(advisoryIDs),
			PkgVersionPairs: len(keys),
		},
	}, nil
}

func buildFST(sortedKeys []string) ([]byte, error) {
	var buf bytes.Buffer
	b, err := vellum.New(&buf, nil)
	if err != nil {
		return nil, fmt.Errorf("fst: vellum new: %w", err)
	}
	for i, k := range sortedKeys {
		if err := b.Insert([]byte(k), uint64(i)); err != nil {
			return nil, fmt.Errorf("fst: vellum insert: %w", err)
		}
	}
	if err := b.Close(); err != nil {
		return nil, fmt.Errorf("fst: vellum close: %w", err)
	}
	return buf.Bytes(), nil
}

// extractPairsFromZip iterates every <id>.json in the zip and materializes
// (advisory_id, pkg, version) tuples for the requested shard.
func extractPairsFromZip(zr *zip.Reader, shard string) ([]AdvisoryPair, int, int, error) {
	var pairs []AdvisoryPair
	advisoryIDs := map[string]struct{}{}
	skipped := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, 0, 0, fmt.Errorf("fst: open %s in zip: %w", f.Name, err)
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, 0, 0, fmt.Errorf("fst: read %s in zip: %w", f.Name, err)
		}
		var r OSVRecord
		if err := json.Unmarshal(body, &r); err != nil {
			continue
		}
		matched := false
		for _, a := range r.Affected {
			if !shardMatches(a.Package.Ecosystem, shard) {
				continue
			}
			matched = true
			if len(a.Versions) == 0 {
				skipped++
				continue
			}
			for _, v := range a.Versions {
				if v == "" {
					continue
				}
				pairs = append(pairs, AdvisoryPair{
					AdvisoryID: r.ID,
					Package:    a.Package.Name,
					Version:    v,
				})
			}
		}
		if matched {
			advisoryIDs[r.ID] = struct{}{}
		}
	}
	return pairs, len(advisoryIDs), skipped, nil
}

func shardMatches(recordEco, shard string) bool {
	if recordEco == shard {
		return true
	}
	// OSV uses compound names for distros: "Debian:11" is part of shard "Debian".
	if len(recordEco) > len(shard) && recordEco[:len(shard)] == shard && recordEco[len(shard)] == ':' {
		return true
	}
	return false
}

func groupByAdvisory(pairs []AdvisoryPair) map[string][]map[string]string {
	out := map[string][]map[string]string{}
	for _, p := range pairs {
		if p.AdvisoryID == "" {
			continue
		}
		out[p.AdvisoryID] = append(out[p.AdvisoryID], map[string]string{
			"pkg":     p.Package,
			"version": p.Version,
		})
	}
	return out
}
