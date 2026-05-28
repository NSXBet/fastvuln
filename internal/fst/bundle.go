package fst

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"
)

// BundleFormatVersion is the manifest schema version. Bumped on incompatible
// changes; older readers reject mismatched bundles.
const BundleFormatVersion = 1

// Manifest is the JSON sidecar that catalogs the bundle. Stored at
// `manifest.json` in the tarball root.
type Manifest struct {
	FormatVersion int                  `json:"format_version"`
	BuiltAt       time.Time            `json:"built_at"`
	Cursor        time.Time            `json:"cursor"`
	Shards        []string             `json:"shards"`
	ShardMeta     map[string]ShardMeta `json:"shard_meta"`
}

// ShardMeta describes one shard's per-file invariants. fst_sha256 is verified
// on load; mismatch rejects the bundle (corrupt download or tampering).
type ShardMeta struct {
	AdvisoryCount    int    `json:"advisory_count"`
	PkgVersionPairs  int    `json:"pkg_version_pairs"`
	SkippedRanges    int    `json:"skipped_ranges"`
	FSTSha256        string `json:"fst_sha256"`
	FSTSizeBytes     int    `json:"fst_size_bytes"`
	SecondaryEntries int    `json:"secondary_entries"`
}

// shardData is the in-memory representation of one shard during pack/unpack.
type shardData struct {
	name          string
	fstBytes      []byte
	advisoriesGZ  []byte // gzip-compressed JSON map advisory_id -> [{pkg, version}, ...]
	secondaryJSON []byte // pending deltas not yet compacted
	meta          ShardMeta
}

// PackBundle writes a tarball with manifest.json + per-shard fst.bin /
// advisories.json.gz / secondary.json. Shards are written in deterministic
// order so identical inputs produce byte-identical bundles.
func PackBundle(w io.Writer, manifest *Manifest, shards map[string]*shardData) error {
	sort.Strings(manifest.Shards)

	manifest.FormatVersion = BundleFormatVersion
	if manifest.ShardMeta == nil {
		manifest.ShardMeta = make(map[string]ShardMeta, len(shards))
	}

	tw := tar.NewWriter(w)

	// Compute fst_sha256 and finalize meta before serializing manifest.
	for _, name := range manifest.Shards {
		s, ok := shards[name]
		if !ok {
			return fmt.Errorf("bundle: shard %q listed in manifest but not provided", name)
		}
		sum := sha256.Sum256(s.fstBytes)
		s.meta.FSTSha256 = hex.EncodeToString(sum[:])
		s.meta.FSTSizeBytes = len(s.fstBytes)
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
		if err := writeTarFile(tw, name+"/advisories.json.gz", s.advisoriesGZ); err != nil {
			return err
		}
		if len(s.secondaryJSON) > 0 {
			if err := writeTarFile(tw, name+"/secondary.json", s.secondaryJSON); err != nil {
				return err
			}
		}
	}
	return tw.Close()
}

// UnpackBundle reads a tarball produced by PackBundle. Verifies fst_sha256
// per shard; returns an error on mismatch.
func UnpackBundle(r io.Reader) (*Manifest, map[string]*shardData, error) {
	tr := tar.NewReader(r)
	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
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
		sum := sha256.Sum256(fstBytes)
		got := hex.EncodeToString(sum[:])
		if got != meta.FSTSha256 {
			return nil, nil, fmt.Errorf("bundle: shard %q: fst sha256 mismatch (got %s want %s)", name, got, meta.FSTSha256)
		}
		shards[name] = &shardData{
			name:          name,
			fstBytes:      fstBytes,
			advisoriesGZ:  files[name+"/advisories.json.gz"],
			secondaryJSON: files[name+"/secondary.json"],
			meta:          meta,
		}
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

// gzipBytes is a small helper used by the builder/delta paths to compress
// the advisories JSON payload.
func gzipBytes(body []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(body); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
