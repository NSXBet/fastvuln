package fst

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/blevesearch/vellum"
)

// OSVRecord is the subset of an OSV advisory the builder consumes.
type OSVRecord struct {
	ID string `json:"id"`
	// Modified is when OSV last changed the record; the newest one in a dump
	// is the cursor the delta worker resumes from.
	Modified time.Time `json:"modified"`
	// Withdrawn is set when the advisory was retracted. A withdrawn record
	// stays in OSV's dumps with its ranges intact, so it must be skipped
	// explicitly or it keeps flagging versions nobody considers vulnerable.
	Withdrawn string `json:"withdrawn,omitempty"`
	Affected  []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			// Type is SEMVER, ECOSYSTEM or GIT. GIT ranges are bounded by
			// commit hashes, not versions, and are skipped.
			Type   string     `json:"type"`
			Events []OSVEvent `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions,omitempty"`
	} `json:"affected"`
}

// OSVEvent is one entry of an OSV range's events list.
type OSVEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// ExtractedRange is a single OSV-derived vulnerable interval for one package.
type ExtractedRange struct {
	Pkg   string
	Intro string
	Fixed string
	Kind  uint8
	Adv   string
}

// BuildShardResult holds everything PackBundle needs for one shard.
type BuildShardResult struct {
	Shard string
	Data  *shardData
	// Cursor is the newest `modified` timestamp among the records the shard
	// was built from — the point from which the modified feed must be replayed.
	// Zero for results not built from a dump.
	Cursor time.Time
}

// FrontCodedDict is a bucket-based front-coded string table.
type FrontCodedDict struct {
	body    []byte
	anchors []uint32
	n       int
	bucket  int
}

func newFrontCodedDict(body []byte, anchors []uint32, n, bucket int) *FrontCodedDict {
	return &FrontCodedDict{body: body, anchors: anchors, n: n, bucket: bucket}
}

// Lookup returns the string at position id (0-based). Returns "" if id is out of range.
func (d *FrontCodedDict) Lookup(id int) string {
	if d == nil || id < 0 || id >= d.n {
		return ""
	}
	bucketIdx := id / d.bucket
	pos := d.anchors[bucketIdx]
	b := d.body[pos:]

	anchorLen, n := binary.Uvarint(b)
	if n <= 0 {
		return ""
	}
	b = b[n:]
	anchor := string(b[:anchorLen])
	b = b[anchorLen:]

	baseInBucket := bucketIdx * d.bucket
	if id == baseInBucket {
		return anchor
	}

	prev := anchor
	for i := baseInBucket + 1; i <= id; i++ {
		shared, n1 := binary.Uvarint(b)
		if n1 <= 0 {
			return ""
		}
		b = b[n1:]
		suffLen, n2 := binary.Uvarint(b)
		if n2 <= 0 {
			return ""
		}
		b = b[n2:]
		cur := prev[:shared] + string(b[:suffLen])
		b = b[suffLen:]
		if i == id {
			return cur
		}
		prev = cur
	}
	return ""
}

func buildFrontCodedDict(keys []string, bucket int) ([]byte, []uint32) {
	var buf bytes.Buffer
	tmp := make([]byte, binary.MaxVarintLen64*2)
	var prev string
	var anchors []uint32
	for i, k := range keys {
		if i%bucket == 0 {
			anchors = append(anchors, uint32(buf.Len()))
			n := binary.PutUvarint(tmp, uint64(len(k)))
			buf.Write(tmp[:n])
			buf.WriteString(k)
		} else {
			shared := commonPrefixLen(prev, k)
			n := binary.PutUvarint(tmp, uint64(shared))
			n2 := binary.PutUvarint(tmp[n:], uint64(len(k)-shared))
			buf.Write(tmp[:n+n2])
			buf.WriteString(k[shared:])
		}
		prev = k
	}
	return buf.Bytes(), anchors
}

func commonPrefixLen(a, b string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}

// BuildShardFromZip builds the range-aware shard index from an OSV all.zip body.
func BuildShardFromZip(shard string, allZip []byte) (*BuildShardResult, error) {
	zr, err := zip.NewReader(bytes.NewReader(allZip), int64(len(allZip)))
	if err != nil {
		return nil, fmt.Errorf("fst: open zip: %w", err)
	}

	ranges, advisoriesWithRanges, advisoryCount, cursor, err := extractRangesFromZip(zr, shard)
	if err != nil {
		return nil, err
	}

	data, err := BuildShardFromRanges(shard, ranges)
	if err != nil {
		return nil, err
	}
	data.meta.AdvisoryCount = advisoryCount
	data.meta.AdvisoriesWithRanges = advisoriesWithRanges
	if advisoryCount > 0 {
		data.meta.CoveragePct = 100.0 * float64(advisoriesWithRanges) / float64(advisoryCount)
	}

	return &BuildShardResult{Shard: shard, Data: data, Cursor: cursor}, nil
}

const (
	maxRowLen     = 1<<24 - 1 // 24-bit length field of the FST value
	maxBlobOffset = 1<<40 - 1 // 40-bit offset field
)

// BuildShardFromRanges builds the shard index from pre-extracted ranges.
// Used by tests and the delta-compaction path.
func BuildShardFromRanges(shard string, ranges []ExtractedRange) (*shardData, error) {
	versionSet := make(map[string]struct{})
	advSet := make(map[string]struct{})
	pkgSet := make(map[string]struct{})
	for _, r := range ranges {
		// "0" means "no lower bound" only as an interval's introduced event;
		// as an enumerated version it is a real one (e.g. malware published
		// as 0) and must be indexed, or that version reads as clean.
		if r.Intro != "" && (r.Intro != "0" || r.Kind == KindPoint) {
			versionSet[r.Intro] = struct{}{}
		}
		if r.Fixed != "" {
			versionSet[r.Fixed] = struct{}{}
		}
		advSet[r.Adv] = struct{}{}
		pkgSet[r.Pkg] = struct{}{}
	}
	versions := sortedStringSet(versionSet)
	advs := sortedStringSet(advSet)
	pkgs := sortedStringSet(pkgSet)

	// ID 0 reserved for "unbounded/none"; real version IDs start at 1.
	verID := make(map[string]uint32, len(versions))
	for i, v := range versions {
		verID[v] = uint32(i + 1)
	}
	advID := make(map[string]uint32, len(advs))
	for i, a := range advs {
		advID[a] = uint32(i)
	}

	// introID encodes an interval's "0" introduced bound as unbounded (ID 0),
	// matching how a point range's "0" is kept as a real version above.
	introID := func(r ExtractedRange) uint32 {
		if r.Intro == "0" && r.Kind != KindPoint {
			return 0
		}
		return verID[r.Intro]
	}

	byPkg := make(map[string][]ExtractedRange, len(pkgs))
	for _, r := range ranges {
		byPkg[r.Pkg] = append(byPkg[r.Pkg], r)
	}

	var blob bytes.Buffer
	tmp := make([]byte, binary.MaxVarintLen64)
	pkgOffsets := make(map[string][2]uint64, len(pkgs))
	for _, p := range pkgs {
		rs := byPkg[p]
		sort.Slice(rs, func(i, j int) bool {
			ai, bi := introID(rs[i]), introID(rs[j])
			if ai != bi {
				return ai < bi
			}
			af, bf := verID[rs[i].Fixed], verID[rs[j].Fixed]
			if af != bf {
				return af < bf
			}
			if rs[i].Kind != rs[j].Kind {
				return rs[i].Kind < rs[j].Kind
			}
			return advID[rs[i].Adv] < advID[rs[j].Adv]
		})
		off := blob.Len()
		n := binary.PutUvarint(tmp, uint64(len(rs)))
		blob.Write(tmp[:n])
		for _, r := range rs {
			n = binary.PutUvarint(tmp, uint64(introID(r)))
			blob.Write(tmp[:n])
			n = binary.PutUvarint(tmp, uint64(verID[r.Fixed]))
			blob.Write(tmp[:n])
			blob.WriteByte(r.Kind)
			n = binary.PutUvarint(tmp, uint64(advID[r.Adv]))
			blob.Write(tmp[:n])
		}
		// The FST value packs offset:40 | length:24. Truncating either would
		// point the package at someone else's ranges (or garbage), so refuse.
		length := blob.Len() - off
		if length > maxRowLen || off > maxBlobOffset {
			return nil, fmt.Errorf("fst: pkg %q: ranges row [%d,+%d) does not fit the FST value (offset ≤ %d, length ≤ %d)", p, off, length, maxBlobOffset, maxRowLen)
		}
		pkgOffsets[p] = [2]uint64{uint64(off), uint64(length)}
	}

	var fstBuf bytes.Buffer
	fb, err := vellum.New(&fstBuf, nil)
	if err != nil {
		return nil, fmt.Errorf("fst: vellum new: %w", err)
	}
	for _, p := range pkgs {
		of := pkgOffsets[p]
		packed := of[0]<<24 | of[1]
		if err := fb.Insert([]byte(p), packed); err != nil {
			return nil, fmt.Errorf("fst: vellum insert: %w", err)
		}
	}
	if err := fb.Close(); err != nil {
		return nil, fmt.Errorf("fst: vellum close: %w", err)
	}
	fstBytes := fstBuf.Bytes()

	verBody, verAnchors := buildFrontCodedDict(versions, 8)
	advBody, advAnchors := buildFrontCodedDict(advs, 8)

	versionsDict := encodeFrontCodedBinary(verBody, verAnchors)
	advisoriesDict := encodeFrontCodedBinary(advBody, advAnchors)

	return &shardData{
		name:           shard,
		fstBytes:       fstBytes,
		rangesBlob:     blob.Bytes(),
		versionsDict:   versionsDict,
		advisoriesDict: advisoriesDict,
		verDict:        newFrontCodedDict(verBody, verAnchors, len(versions), 8),
		advDict:        newFrontCodedDict(advBody, advAnchors, len(advs), 8),
		meta: ShardMeta{
			RangeCount:     len(ranges),
			PkgCount:       len(pkgs),
			UniqueVersions: len(versions),
			// Sizes the dictionary on unpack; see ShardMeta.AdvisoryDictSize.
			AdvisoryDictSize: len(advs),
		},
	}, nil
}

// encodeFrontCodedBinary packs the body + anchors into a single []byte for serialization.
// Format: [n_anchors:uint32le][anchors...uint32le][body...]
func encodeFrontCodedBinary(body []byte, anchors []uint32) []byte {
	out := make([]byte, 4+4*len(anchors)+len(body))
	binary.LittleEndian.PutUint32(out, uint32(len(anchors)))
	for i, a := range anchors {
		binary.LittleEndian.PutUint32(out[4+4*i:], a)
	}
	copy(out[4+4*len(anchors):], body)
	return out
}

// decodeFrontCodedBinary decodes a []byte produced by encodeFrontCodedBinary.
func decodeFrontCodedBinary(b []byte, n, bucket int) (*FrontCodedDict, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("fst: front-coded dict too short")
	}
	nAnchors := int(binary.LittleEndian.Uint32(b))
	if len(b) < 4+4*nAnchors {
		return nil, fmt.Errorf("fst: front-coded dict anchors truncated")
	}
	anchors := make([]uint32, nAnchors)
	for i := range anchors {
		anchors[i] = binary.LittleEndian.Uint32(b[4+4*i:])
	}
	// One anchor per bucket. A count that doesn't match n means the dictionary
	// was sized from the wrong field; Lookup would silently return "" (or index
	// past the anchors) for the tail, so refuse to load it.
	if want := (n + bucket - 1) / bucket; nAnchors != want {
		return nil, fmt.Errorf("fst: front-coded dict has %d anchors, want %d for %d entries", nAnchors, want, n)
	}
	body := b[4+4*nAnchors:]
	return newFrontCodedDict(body, anchors, n, bucket), nil
}

func extractRangesFromZip(zr *zip.Reader, shard string) ([]ExtractedRange, int, int, time.Time, error) {
	var ranges []ExtractedRange
	var newest time.Time
	advisoryIDs := map[string]struct{}{}
	advisoriesWithRanges := map[string]struct{}{}

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, 0, 0, time.Time{}, fmt.Errorf("fst: open %s in zip: %w", f.Name, err)
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, 0, 0, time.Time{}, fmt.Errorf("fst: read %s in zip: %w", f.Name, err)
		}
		var r OSVRecord
		if err := json.Unmarshal(body, &r); err != nil {
			// Skipping it would publish an index silently missing an advisory.
			return nil, 0, 0, time.Time{}, fmt.Errorf("fst: parse %s in zip: %w", f.Name, err)
		}
		// Withdrawn records count too: withdrawing is a modification the delta
		// worker must not replay as new.
		if r.Modified.After(newest) {
			newest = r.Modified
		}
		if r.Withdrawn != "" {
			continue
		}
		extracted := extractRangesFromRecord(&r, shard)
		for _, a := range r.Affected {
			if !shardMatches(a.Package.Ecosystem, shard) {
				continue
			}
			advisoryIDs[r.ID] = struct{}{}
		}
		if len(extracted) > 0 {
			advisoriesWithRanges[r.ID] = struct{}{}
			ranges = append(ranges, extracted...)
		}
	}
	return ranges, len(advisoriesWithRanges), len(advisoryIDs), newest, nil
}

// ExtractRangesFromRecord extracts all ranges from a single OSV advisory for the given shard.
func ExtractRangesFromRecord(shard string, r *OSVRecord) []ExtractedRange {
	return extractRangesFromRecord(r, shard)
}

func extractRangesFromRecord(r *OSVRecord, shard string) []ExtractedRange {
	if r.Withdrawn != "" {
		return nil
	}
	var out []ExtractedRange
	for _, a := range r.Affected {
		if !shardMatches(a.Package.Ecosystem, shard) {
			continue
		}
		pkg := NormalizePkg(shard, a.Package.Name)
		for _, rg := range a.Ranges {
			if rg.Type == "GIT" {
				continue
			}
			out = appendRangeIntervals(out, shard, pkg, r.ID, rg.Events)
		}
		for _, v := range a.Versions {
			if v == "" {
				continue
			}
			out = append(out, ExtractedRange{pkg, v, v, 2, r.ID})
		}
	}
	return out
}

// rangeEvent is one OSV range event reduced to its kind and version.
type rangeEvent struct {
	kind    uint8 // evIntroduced, evFixed or evLastAffected
	version string
	parsed  CanonicalVersion // nil for an introduced "0"
}

const (
	evIntroduced uint8 = iota
	evFixed
	evLastAffected
)

// appendRangeIntervals turns one OSV range's events into vulnerable intervals
// the way the OSV spec evaluates them: events sorted by version, then swept
// with an "affected" flag that introduced sets and fixed / last_affected clear.
//
// Pairing events in the order they are listed is NOT equivalent. Real records
// list them out of order (npm grunt-radical: introduced 0.0.14, fixed 0.0.13,
// which OSV evaluates as "≥ 0.0.14 is affected"); pairing them as written
// yields an empty interval and a false negative against OSV. The sweep also
// gives the spec's answer for an introduced while already affected (no-op)
// and a fixed with nothing introduced (ignored). limit events are ignored,
// which can only widen an interval.
//
// One deliberate departure from the spec's pseudo-code, to match what
// api.osv.dev answers: a last_affected that arrives when the range is already
// closed still closes an interval from the introduced that opened the previous
// one. PyPI records chain them — avif is introduced 0, last_affected 0.8.0,
// last_affected 0.8.1 — and OSV reports the later versions affected (78 of 78
// such probes against the API), while the strict sweep would call them clean.
// A second fixed after a fixed does NOT extend the interval; there OSV follows
// the spec.
//
// When some event version doesn't parse the events can't be ordered, so they
// are swept as listed; the interval holding the unparseable bound then makes
// lookups answer "unknown" rather than guess.
func appendRangeIntervals(out []ExtractedRange, shard, pkg, adv string, events []OSVEvent) []ExtractedRange {
	evs := make([]rangeEvent, 0, len(events))
	sortable := true
	for _, e := range events {
		var ev rangeEvent
		switch {
		case e.Introduced != "":
			ev = rangeEvent{kind: evIntroduced, version: e.Introduced}
		case e.Fixed != "":
			ev = rangeEvent{kind: evFixed, version: e.Fixed}
		case e.LastAffected != "":
			ev = rangeEvent{kind: evLastAffected, version: e.LastAffected}
		default:
			continue // limit, or an empty event
		}
		if !(ev.kind == evIntroduced && ev.version == "0") {
			v, ok := ParseVersion(shard, ev.version)
			if !ok {
				sortable = false
			}
			ev.parsed = v
		}
		evs = append(evs, ev)
	}
	if sortable {
		// Stable, so events at an equal version keep their listed order.
		sort.SliceStable(evs, func(i, j int) bool {
			a, b := evs[i].parsed, evs[j].parsed
			if a == nil || b == nil {
				return a == nil && b != nil // introduced "0" sorts first
			}
			return a.Less(b)
		})
	}

	affected := false
	opened := false // some introduced has opened an interval
	intro := ""
	for _, ev := range evs {
		switch ev.kind {
		case evIntroduced:
			if !affected {
				affected, opened = true, true
				intro = ev.version
				if intro == "0" {
					intro = ""
				}
			}
		case evFixed:
			if affected {
				out = append(out, ExtractedRange{pkg, intro, ev.version, KindFixedExclusive, adv})
				affected = false
			}
		case evLastAffected:
			if affected || opened {
				out = append(out, ExtractedRange{pkg, intro, ev.version, KindLastAffected, adv})
				affected = false
			}
		}
	}
	if affected {
		out = append(out, ExtractedRange{pkg, intro, "", KindFixedExclusive, adv})
	}
	return out
}

func shardMatches(recordEco, shard string) bool {
	if recordEco == shard {
		return true
	}
	if len(recordEco) > len(shard) && recordEco[:len(shard)] == shard && recordEco[len(shard)] == ':' {
		return true
	}
	return false
}

func sortedStringSet(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
