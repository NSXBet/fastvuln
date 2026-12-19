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
	"strings"
	"time"
)

// BundleFormatVersion 5: fst.bin is a MARISA trie of the package names plus
// the end offset of each ranges row, the rows in trie key-ID order.
//
// v4: each shard carries advisories.meta (kind, severity,
// aliases per advisories.dict entry) and secondary rows carry their
// advisory's metadata, so lookups can report what matched (ADR-0012).
//
// v3 had no metadata; v2 sized advisories.dict by AdvisoryCount, which
// diverges from the dictionary after the first compaction. Older bundles are
// refused rather than read — rebuild them with build-full.
const BundleFormatVersion = 5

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
	Cursors map[string]time.Time `json:"cursors"`
	// Source names the advisory database the bundle was built from ("osv").
	// One bundle stream holds one source.
	Source    string               `json:"source,omitempty"`
	Shards    []string             `json:"shards"`
	ShardMeta map[string]ShardMeta `json:"shard_meta"`
}

// ShardMeta describes one shard's per-file invariants.
type ShardMeta struct {
	// Provenance identifies the builder that produced the shard. It is not
	// an attestation and is absent on locally built feed shards.
	Provenance           string  `json:"provenance,omitempty"`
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
	// Every file of a shard is checksummed: a corrupted versions.dict or
	// secondary.bin decodes fine and silently changes which versions match.
	VersionsDictSha256   string `json:"versions_dict_sha256"`
	AdvisoriesDictSha256 string `json:"advisories_dict_sha256"`
	AdvisoriesMetaSha256 string `json:"advisories_meta_sha256"`
	SecondarySha256      string `json:"secondary_sha256"`
	SecondaryDirtyPkgs   int    `json:"secondary_dirty_pkgs"`
}

// shardData is the in-memory representation of one shard during pack/unpack.
type shardData struct {
	name           string
	fstBytes       []byte
	rangesBlob     []byte
	versionsDict   []byte
	advisoriesDict []byte
	advisoriesMeta []byte
	secondaryBin   []byte
	meta           ShardMeta
	verDict        *FrontCodedDict
	advDict        *FrontCodedDict
	advMeta        *metaTable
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
		s.meta.RangesBlobSha256 = sha256Hex(s.rangesBlob)
		s.meta.RangesBlobSizeBytes = len(s.rangesBlob)
		s.meta.VersionsDictSha256 = sha256Hex(s.versionsDict)
		s.meta.AdvisoriesDictSha256 = sha256Hex(s.advisoriesDict)
		s.meta.AdvisoriesMetaSha256 = sha256Hex(s.advisoriesMeta)
		s.meta.SecondarySha256 = sha256Hex(s.secondaryBin)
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
		if err := writeTarFile(tw, name+"/advisories.meta", s.advisoriesMeta); err != nil {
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
	manifest, shards, _, err := unpackBundle(r)
	return manifest, shards, err
}

// unpackBundle is UnpackBundle that also returns the tarball's files by path.
func unpackBundle(r io.Reader) (*Manifest, map[string]*shardData, map[string][]byte, error) {
	tr := tar.NewReader(r)
	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, nil, fmt.Errorf("bundle: tar next: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		buf, err := io.ReadAll(tr)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("bundle: read %q: %w", hdr.Name, err)
		}
		files[hdr.Name] = buf
	}
	manifest, shards, err := UnpackFiles(files)
	if err != nil {
		return nil, nil, nil, err
	}
	return manifest, shards, files, nil
}

// UnpackFiles is UnpackBundle for a bundle held as its files, by path: what a
// stream downloads (ADR-0016). It runs the same checks, every file against
// the manifest's sha256 included, and the shards keep the slices: no copy.
func UnpackFiles(files map[string][]byte) (*Manifest, map[string]*shardData, error) {
	manifestBytes, ok := files[ManifestPath]
	if !ok {
		return nil, nil, fmt.Errorf("bundle: manifest.json missing")
	}
	manifest, err := ParseManifest(manifestBytes)
	if err != nil {
		return nil, nil, err
	}

	shards := make(map[string]*shardData, len(manifest.Shards))
	for _, name := range manifest.Shards {
		if _, ok := files[name+"/fst.bin"]; !ok {
			return nil, nil, fmt.Errorf("bundle: shard %q: fst.bin missing", name)
		}
		sd, err := decodeShard(manifest, name, func(file string) []byte { return files[name+"/"+file] }, true)
		if err != nil {
			return nil, nil, err
		}
		shards[name] = sd
	}
	return manifest, shards, nil
}

// ErrOlderFormat means a bundle was written in an older format than this
// build reads, as a live stream is right after a format bump. Its message
// keeps "older format": the build-full workflow matches on it.
var ErrOlderFormat = errors.New("bundle in an older format than this build reads")

// ErrNewerFormat means a bundle was written in a newer format than this build
// reads: the client is out of date, not the bundle.
var ErrNewerFormat = errors.New("bundle in a newer format than this build reads (update fastvuln)")

// ManifestPath is the path of the manifest in a bundle.
const ManifestPath = "manifest.json"

// ParseManifest decodes a manifest.json and checks what must hold before
// anything is read or written by it: the format version this build reads, and
// shard names that are plain directory names.
func ParseManifest(body []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("bundle: unmarshal manifest: %w", err)
	}
	if m.FormatVersion < BundleFormatVersion {
		return nil, fmt.Errorf("bundle: format version %d, want %d: %w", m.FormatVersion, BundleFormatVersion, ErrOlderFormat)
	}
	if m.FormatVersion > BundleFormatVersion {
		return nil, fmt.Errorf("bundle: format version %d, want %d: %w", m.FormatVersion, BundleFormatVersion, ErrNewerFormat)
	}
	if err := m.checkShardNames(); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	return &m, nil
}

// File is one file of a bundle. Path is ManifestPath or "<shard>/<name>";
// Sha256 is of Data. A bundle stream stores each file as its own blob, so a
// file that did not change between two bundles is neither uploaded nor
// downloaded again (ADR-0016).
type File struct {
	Path   string
	Sha256 string
	Data   []byte
}

// SplitBundle returns the files of a bundle tarball, the manifest first and
// then every shard's files in manifest order, after the checks of
// UnpackBundle. The sha256 of manifest.json identifies the bundle: the
// manifest carries the sha256 of every other file.
func SplitBundle(bundle []byte) (*Manifest, []File, error) {
	manifest, _, raw, err := unpackBundle(bytes.NewReader(bundle))
	if err != nil {
		return nil, nil, err
	}
	refs := manifest.Files()
	files := make([]File, 0, 1+len(refs))
	files = append(files, File{Path: ManifestPath, Sha256: sha256Hex(raw[ManifestPath]), Data: raw[ManifestPath]})
	for _, ref := range refs {
		files = append(files, File{Path: ref.Path, Sha256: ref.Sha256, Data: raw[ref.Path]})
	}
	return manifest, files, nil
}

// JoinBundle writes files as a bundle tarball: the inverse of SplitBundle,
// byte for byte. Nothing is checked here; UnpackBundle checks whatever reads
// the result.
func JoinBundle(w io.Writer, files []File) error {
	tw := tar.NewWriter(w)
	for _, f := range files {
		// As PackBundle: an empty secondary.bin is left out.
		if len(f.Data) == 0 && strings.HasSuffix(f.Path, "/secondary.bin") {
			continue
		}
		if err := writeTarFile(tw, f.Path, f.Data); err != nil {
			return err
		}
	}
	return tw.Close()
}

// FileRef names one shard file of a bundle with the sha256 its manifest
// records for it.
type FileRef struct {
	Path   string // "<shard>/<name>"
	Sha256 string
}

// Files lists every shard file the manifest describes, in bundle order. The
// manifest itself is not in the list.
func (m *Manifest) Files() []FileRef {
	refs := make([]FileRef, 0, len(m.Shards)*len(shardFiles))
	for _, shard := range m.Shards {
		meta := m.ShardMeta[shard]
		for _, f := range shardFiles {
			sha, _ := meta.expected(f)
			refs = append(refs, FileRef{Path: shard + "/" + f, Sha256: sha})
		}
	}
	return refs
}

// ValidFilePath reports whether path can name a file of a bundle: the
// manifest, or one of the shard files under a valid shard name. A stream's
// file list is checked with it before anything is downloaded.
func ValidFilePath(path string) bool {
	if path == ManifestPath {
		return true
	}
	shard, name, ok := strings.Cut(path, "/")
	if !ok || !validShardName(shard) {
		return false
	}
	for _, f := range shardFiles {
		if name == f {
			return true
		}
	}
	return false
}

// shardFiles are the files of a shard, in bundle and directory order. A shard
// without a delta layer has an empty secondary.bin.
var shardFiles = []string{"fst.bin", "ranges.bin", "versions.dict", "advisories.dict", "advisories.meta", "secondary.bin"}

// expected returns the sha256 and, when the manifest records it, the size of
// one shard file.
func (m ShardMeta) expected(file string) (sha string, size int) {
	switch file {
	case "fst.bin":
		return m.FSTSha256, m.FSTSizeBytes
	case "ranges.bin":
		return m.RangesBlobSha256, m.RangesBlobSizeBytes
	case "versions.dict":
		return m.VersionsDictSha256, -1
	case "advisories.dict":
		return m.AdvisoriesDictSha256, -1
	case "advisories.meta":
		return m.AdvisoriesMetaSha256, -1
	case "secondary.bin":
		return m.SecondarySha256, -1
	}
	return "", -1
}

// decodeShard builds a shard from its files. With verify, every file is
// checked against the manifest's sha256; without it (a local database that
// was verified when written) only the recorded sizes are, so a truncated file
// still fails instead of loading as a shard that matches less.
func decodeShard(manifest *Manifest, name string, file func(string) []byte, verify bool) (*shardData, error) {
	meta, ok := manifest.ShardMeta[name]
	if !ok {
		return nil, fmt.Errorf("bundle: shard %q has no shard_meta", name)
	}
	// A missing file checks as empty, so a dropped ranges.bin or dictionary
	// fails here instead of loading as a shard that matches nothing.
	for _, f := range shardFiles {
		want, size := meta.expected(f)
		b := file(f)
		if verify {
			if got := sha256Hex(b); got != want {
				return nil, fmt.Errorf("bundle: shard %q: %s sha256 mismatch (got %s want %s)", name, f, got, want)
			}
		} else if size >= 0 && len(b) != size {
			return nil, fmt.Errorf("bundle: shard %q: %s is %d bytes, manifest says %d", name, f, len(b), size)
		}
	}
	sd := &shardData{
		name:           name,
		fstBytes:       file("fst.bin"),
		rangesBlob:     file("ranges.bin"),
		versionsDict:   file("versions.dict"),
		advisoriesDict: file("advisories.dict"),
		advisoriesMeta: file("advisories.meta"),
		secondaryBin:   file("secondary.bin"),
		meta:           meta,
	}
	vd, err := decodeFrontCodedBinary(sd.versionsDict, meta.UniqueVersions, 8)
	if err != nil {
		return nil, fmt.Errorf("bundle: shard %q: versions dict: %w", name, err)
	}
	sd.verDict = vd
	ad, err := decodeFrontCodedBinary(sd.advisoriesDict, meta.AdvisoryDictSize, 8)
	if err != nil {
		return nil, fmt.Errorf("bundle: shard %q: advisories dict: %w", name, err)
	}
	sd.advDict = ad
	am, err := decodeMetaTable(sd.advisoriesMeta, meta.AdvisoryDictSize)
	if err != nil {
		return nil, fmt.Errorf("bundle: shard %q: %w", name, err)
	}
	sd.advMeta = am
	return sd, nil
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

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// checkShardNames refuses shard names that are not a plain, portable
// directory name: they become directories when a bundle is written to disk,
// and a manifest naming "../x" (or, on Windows, "C:x" or "NUL") would write
// outside it. OSV ecosystem names ("npm", "crates.io", "Rocky Linux") pass.
func (m *Manifest) checkShardNames() error {
	seen := make(map[string]bool, len(m.Shards))
	for _, name := range m.Shards {
		if !validShardName(name) {
			return fmt.Errorf("invalid shard name %q", name)
		}
		if seen[name] {
			return fmt.Errorf("shard %q listed twice", name)
		}
		seen[name] = true
	}
	return nil
}

func validShardName(name string) bool {
	if name == "" || len(name) > 64 || strings.HasPrefix(name, ".") || strings.HasPrefix(name, " ") ||
		strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return false
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' || r == ' '
		if !ok {
			return false
		}
	}
	// Windows device names, with or without an extension.
	base, _, _ := strings.Cut(strings.ToUpper(name), ".")
	switch base {
	case "CON", "PRN", "AUX", "NUL":
		return false
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '0' && base[3] <= '9' {
		return false
	}
	return true
}
