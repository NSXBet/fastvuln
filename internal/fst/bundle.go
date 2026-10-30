package fst

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"
)

// BundleFormatVersion 3: advisories.dict is sized by ShardMeta.AdvisoryDictSize.
// v2 sized it by AdvisoryCount, which diverges from the dictionary after the
// first compaction and corrupts advisory identity, so v2 bundles are refused
// rather than read — rebuild them with build-full.
const BundleFormatVersion = 3

// Manifest is the JSON sidecar that catalogs the bundle.
type Manifest struct {
	FormatVersion int       `json:"format_version"`
	BuiltAt       time.Time `json:"built_at"`
	// Cursor is the oldest of Cursors, kept for display and logs.
	Cursor time.Time `json:"cursor"`
	// Cursors holds, per shard, the newest OSV `modified` timestamp already
	// reflected in the index. The delta worker replays each shard's modified
	// feed strictly after its own cursor. Per shard because OSV exports each
	// ecosystem independently: a single cursor advanced by the busiest shard
	// would skip rows a slower shard publishes later.
	Cursors   map[string]time.Time `json:"cursors"`
	Shards    []string             `json:"shards"`
	ShardMeta map[string]ShardMeta `json:"shard_meta"`
}

// ShardMeta describes one shard's per-file invariants.
type ShardMeta struct {
	AdvisoryCount        int     `json:"advisory_count"`
	AdvisoriesWithRanges int     `json:"advisories_with_ranges"`
	CoveragePct          float64 `json:"coverage_pct"`
	RangeCount           int     `json:"range_count"`
	PkgCount             int     `json:"pkg_count"`
	UniqueVersions       int     `json:"unique_versions"`
	// AdvisoryDictSize is the number of entries in advisories.dict — the
	// advisories that contributed at least one range. It is NOT AdvisoryCount
	// (every advisory naming the shard, ranged or not), which compaction
	// carries forward from the previous base.
	AdvisoryDictSize    int    `json:"advisory_dict_size"`
	FSTSha256           string `json:"fst_sha256"`
	FSTSizeBytes        int    `json:"fst_size_bytes"`
	RangesBlobSha256    string `json:"ranges_blob_sha256"`
	RangesBlobSizeBytes int    `json:"ranges_blob_size_bytes"`
	SecondaryDirtyPkgs  int    `json:"secondary_dirty_pkgs"`
}

// shardData is the in-memory representation of one shard during pack/unpack.
type shardData struct {
	name           string
	fstBytes       []byte
	rangesBlob     []byte
	versionsDict   []byte
	advisoriesDict []byte
	secondaryBin   []byte
	meta           ShardMeta
	verDict        *FrontCodedDict
	advDict        *FrontCodedDict
}

// PackBundle writes a tarball with manifest.json + per-shard files.
func PackBundle(w io.Writer, manifest *Manifest, shards map[string]*shardData) error {
	sort.Strings(manifest.Shards)
	manifest.FormatVersion = BundleFormatVersion
	if manifest.ShardMeta == nil {
		manifest.ShardMeta = make(map[string]ShardMeta, len(shards))
	}

	tw := tar.NewWriter(w)

	for _, name := range manifest.Shards {
		s, ok := shards[name]
		if !ok {
			return fmt.Errorf("bundle: shard %q listed in manifest but not provided", name)
		}
		fstSum := sha256.Sum256(s.fstBytes)
		s.meta.FSTSha256 = hex.EncodeToString(fstSum[:])
		s.meta.FSTSizeBytes = len(s.fstBytes)
		rangesSum := sha256.Sum256(s.rangesBlob)
		s.meta.RangesBlobSha256 = hex.EncodeToString(rangesSum[:])
		s.meta.RangesBlobSizeBytes = len(s.rangesBlob)
		manifest.ShardMeta[name] = s.meta
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("bundle: marshal manifest: %w", err)
	}
	if err := writeTarFile(tw, "manifest.json", manifestBytes); err != nil {
		return err
	}

	for _, name := range manifest.Shards {
		s := shards[name]
		if err := writeTarFile(tw, name+"/fst.bin", s.fstBytes); err != nil {
			return err
		}
		if err := writeTarFile(tw, name+"/ranges.bin", s.rangesBlob); err != nil {
			return err
		}
		if err := writeTarFile(tw, name+"/versions.dict", s.versionsDict); err != nil {
			return err
		}
		if err := writeTarFile(tw, name+"/advisories.dict", s.advisoriesDict); err != nil {
			return err
		}
		if len(s.secondaryBin) > 0 {
			if err := writeTarFile(tw, name+"/secondary.bin", s.secondaryBin); err != nil {
				return err
			}
		}
	}
	return tw.Close()
}

// UnpackBundle reads a tarball produced by PackBundle.
func UnpackBundle(r io.Reader) (*Manifest, map[string]*shardData, error) {
	tr := tar.NewReader(r)
	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("bundle: tar next: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		buf, err := io.ReadAll(tr)
		if err != nil {
			return nil, nil, fmt.Errorf("bundle: read %q: %w", hdr.Name, err)
		}
		files[hdr.Name] = buf
	}

	manifestBytes, ok := files["manifest.json"]
	if !ok {
		return nil, nil, fmt.Errorf("bundle: manifest.json missing")
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, nil, fmt.Errorf("bundle: unmarshal manifest: %w", err)
	}
	if manifest.FormatVersion != BundleFormatVersion {
		return nil, nil, fmt.Errorf("bundle: format version %d, want %d", manifest.FormatVersion, BundleFormatVersion)
	}

	shards := make(map[string]*shardData, len(manifest.Shards))
	for _, name := range manifest.Shards {
		fstBytes, ok := files[name+"/fst.bin"]
		if !ok {
			return nil, nil, fmt.Errorf("bundle: shard %q: fst.bin missing", name)
		}
		meta := manifest.ShardMeta[name]
		fstSum := sha256.Sum256(fstBytes)
		if got := hex.EncodeToString(fstSum[:]); got != meta.FSTSha256 {
			return nil, nil, fmt.Errorf("bundle: shard %q: fst sha256 mismatch (got %s want %s)", name, got, meta.FSTSha256)
		}
		rangesBlob := files[name+"/ranges.bin"]
		if rangesBlob != nil {
			rangesSum := sha256.Sum256(rangesBlob)
			if got := hex.EncodeToString(rangesSum[:]); got != meta.RangesBlobSha256 {
				return nil, nil, fmt.Errorf("bundle: shard %q: ranges blob sha256 mismatch (got %s want %s)", name, got, meta.RangesBlobSha256)
			}
		}

		sd := &shardData{
			name:           name,
			fstBytes:       fstBytes,
			rangesBlob:     rangesBlob,
			versionsDict:   files[name+"/versions.dict"],
			advisoriesDict: files[name+"/advisories.dict"],
			secondaryBin:   files[name+"/secondary.bin"],
			meta:           meta,
		}

		if len(sd.versionsDict) > 0 {
			vd, err := decodeFrontCodedBinary(sd.versionsDict, meta.UniqueVersions, 8)
			if err != nil {
				return nil, nil, fmt.Errorf("bundle: shard %q: versions dict: %w", name, err)
			}
			sd.verDict = vd
		}
		if len(sd.advisoriesDict) > 0 {
			ad, err := decodeFrontCodedBinary(sd.advisoriesDict, meta.AdvisoryDictSize, 8)
			if err != nil {
				return nil, nil, fmt.Errorf("bundle: shard %q: advisories dict: %w", name, err)
			}
			sd.advDict = ad
		}

		shards[name] = sd
	}
	return &manifest, shards, nil
}

func writeTarFile(tw *tar.Writer, name string, body []byte) error {
	if err := tw.WriteHeader(&tar.Header{
		Name:    name,
		Mode:    0o644,
		Size:    int64(len(body)),
		ModTime: time.Unix(0, 0),
	}); err != nil {
		return fmt.Errorf("bundle: tar header %q: %w", name, err)
	}
	if _, err := tw.Write(body); err != nil {
		return fmt.Errorf("bundle: tar write %q: %w", name, err)
	}
	return nil
}

// PackBundleFromResults is the worker-facing helper that accepts BuildShardResults.
func PackBundleFromResults(w io.Writer, manifest *Manifest, results []*BuildShardResult) error {
	shards := make(map[string]*shardData, len(results))
	for _, r := range results {
		shards[r.Shard] = r.Data
	}
	return PackBundle(w, manifest, shards)
}

// UnpackBundleForUpdate unpacks a bundle for use by apply-delta.
// Returns the manifest and a slice of BuildShardResults for re-packing.
func UnpackBundleForUpdate(r io.Reader) (*Manifest, []*BuildShardResult, error) {
	manifest, shards, err := UnpackBundle(r)
	if err != nil {
		return nil, nil, err
	}
	results := make([]*BuildShardResult, 0, len(shards))
	for name, sd := range shards {
		results = append(results, &BuildShardResult{Shard: name, Data: sd})
	}
	return manifest, results, nil
}

// encodeSecondaryRanges gob-encodes a map[pkg]→[]ExtractedRange for secondary.bin.
func encodeSecondaryRanges(m map[string][]ExtractedRange) ([]byte, error) {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decodeSecondaryRanges gob-decodes the secondary.bin bytes.
func decodeSecondaryRanges(b []byte) (map[string][]ExtractedRange, error) {
	var m map[string][]ExtractedRange
	if err := gob.NewDecoder(bytes.NewReader(b)).Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

// SetCursor records shard's cursor and recomputes Cursor as the oldest one.
func (m *Manifest) SetCursor(shard string, t time.Time) {
	if m.Cursors == nil {
		m.Cursors = map[string]time.Time{}
	}
	m.Cursors[shard] = t
	first := true
	for _, c := range m.Cursors {
		if first || c.Before(m.Cursor) {
			m.Cursor = c
			first = false
		}
	}
}
