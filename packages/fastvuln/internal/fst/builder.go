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

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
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
	// Aliases, Severity and DatabaseSpecific feed AdvisoryMeta (MetaFromRecord).
	Aliases  []string `json:"aliases,omitempty"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity,omitempty"`
	// DatabaseSpecific is free-form per database; only a severity label is read.
	DatabaseSpecific json.RawMessage `json:"database_specific,omitempty"`
	Affected         []struct {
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
	Limit        string `json:"limit,omitempty"`
}

// ExtractedRange is a single OSV-derived vulnerable interval for one package.
type ExtractedRange struct {
	Pkg   string
	Intro string
	Fixed string
	Kind  uint8
	Adv   string
	// Meta describes Adv; every range of one advisory points at the same
	// value. nil means "known only by its id" (defaultMeta).
	Meta *AdvisoryMeta
}

// MetaOf returns r's advisory metadata, or what its id alone implies.
func (r ExtractedRange) MetaOf() AdvisoryMeta {
	if r.Meta != nil {
		return *r.Meta
	}
	return defaultMeta(r.Adv)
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

// OSVShardProvenance marks shards built from an OSV dump.
const OSVShardProvenance = "osv-dump-v1"

// BuildShardFromZip builds the range-aware shard index from an OSV all.zip body.
func BuildShardFromZip(shard string, allZip []byte) (*BuildShardResult, error) {
	return BuildShardFromZipRecorded(nil, shard, allZip)
}

// BuildShardFromZipRecorded separates reading the dump from building its FST.
func BuildShardFromZipRecorded(rec *events.Recorder, shard string, allZip []byte) (*BuildShardResult, error) {
	read := rec.Start(events.SpanBuildRead)
	rec.Set(read, events.Ecosystem(shard), events.Int(events.AttrBytes, len(allZip)))
	zr, err := zip.NewReader(bytes.NewReader(allZip), int64(len(allZip)))
	if err != nil {
		rec.End(read)
		return nil, fmt.Errorf("fst: open zip: %w", err)
	}

	ranges, advisoriesWithRanges, advisoryCount, cursor, err := extractRangesFromZip(zr, shard)
	rec.Set(read, events.Int(events.AttrFiles, len(zr.File)), events.Int(events.AttrRecords, advisoryCount))
	rec.End(read)
	if err != nil {
		return nil, err
	}

	sp := rec.Start(events.SpanBuildFST)
	data, err := BuildShardFromRanges(shard, ranges)
	rec.Set(sp, events.Ecosystem(shard), events.Int(events.AttrRecords, len(ranges)))
	rec.End(sp)
	if err != nil {
		return nil, err
	}
	data.meta.AdvisoryCount = advisoryCount
	data.meta.Provenance = OSVShardProvenance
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
	advMeta := make(map[string]AdvisoryMeta)
	for _, r := range ranges {
		if _, ok := advMeta[r.Adv]; !ok || r.Meta != nil {
			advMeta[r.Adv] = r.MetaOf()
		}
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
	advisoriesMeta := encodeMetaTable(advs, func(id string) AdvisoryMeta { return advMeta[id] })
	metaTbl, err := decodeMetaTable(advisoriesMeta, len(advs))
	if err != nil {
		return nil, err
	}

	return &shardData{
		name:           shard,
		fstBytes:       fstBytes,
		rangesBlob:     blob.Bytes(),
		versionsDict:   versionsDict,
		advisoriesDict: advisoriesDict,
		advisoriesMeta: advisoriesMeta,
		verDict:        newFrontCodedDict(verBody, verAnchors, len(versions), 8),
		advDict:        newFrontCodedDict(advBody, advAnchors, len(advs), 8),
		advMeta:        metaTbl,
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
			out = append(out, ExtractedRange{Pkg: pkg, Intro: v, Fixed: v, Kind: KindPoint, Adv: r.ID})
		}
	}
	if len(out) > 0 {
		meta := MetaFromRecord(r)
		for i := range out {
			out[i].Meta = &meta
		}
	}
	return out
}

// rangeEvent is one OSV range event reduced to its kind and version.
type rangeEvent struct {
	kind    uint8 // evIntroduced … evLimit, in api.osv.dev's tie-break order
	version string
	parsed  CanonicalVersion // nil for an introduced "0", or if unparseable
}

// Event kinds, in the order api.osv.dev breaks ties between events at one
// version (osv.dev go/internal/database/datastore/vulnerability_matching.go,
// eventTypeOrder).
const (
	evIntroduced uint8 = iota
	evLastAffected
	evFixed
	evLimit
)

// appendRangeIntervals turns one OSV range's events into vulnerable intervals
// that answer exactly as api.osv.dev evaluates a range
// (versionIsMatchEcosystem in osv.dev's vulnerability_matching.go):
//
//  1. sort the events by version, ties by kind: introduced < last_affected <
//     fixed < limit;
//  2. for a queried version v, the LAST event at or below v decides: an
//     introduced means affected; a last_affected means affected only when v
//     is exactly its version; a fixed or limit means not affected.
//
// So what lies between two consecutive event versions is decided by the last
// event of the lower one, and an event version itself is affected unless a
// fixed or limit sits there. Translated to intervals: an introduced opens one
// (if none is open), a fixed or limit closes it before its version, a
// last_affected closes it at its version — or, with nothing open, covers just
// its own version.
//
// Pairing events in the order the record lists them is not equivalent: npm
// grunt-radical lists introduced 0.0.14, fixed 0.0.13, which OSV answers as
// "≥ 0.0.14 affected" and listed-order pairing turned into nothing. PyPI avif
// chains introduced 0, last_affected 0.8.0, last_affected 0.8.1: OSV answers
// 0.8.1 affected but not what lies between 0.8.0 and 0.8.1.
//
// An introduced "0" is unbounded — below every version, pre-releases
// included — which is also how osv.dev parses it (parseWrapped, isZero).
//
// One deliberate departure, toward blocking: when some event version doesn't
// parse, the events are evaluated as listed and the interval holding the bad
// bound makes lookups answer "unknown". OSV string-sorts them and skips the
// bad one, which can silently drop a range.
func appendRangeIntervals(out []ExtractedRange, shard, pkg, adv string, events []OSVEvent) []ExtractedRange {
	evs := make([]rangeEvent, 0, len(events))
	sortable := true
	for _, e := range events {
		var ev rangeEvent
		switch {
		case e.Introduced != "":
			ev = rangeEvent{kind: evIntroduced, version: e.Introduced}
		case e.LastAffected != "":
			ev = rangeEvent{kind: evLastAffected, version: e.LastAffected}
		case e.Fixed != "":
			ev = rangeEvent{kind: evFixed, version: e.Fixed}
		case e.Limit != "":
			ev = rangeEvent{kind: evLimit, version: e.Limit}
		default:
			continue // empty event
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
	sameVersion := func(a, b rangeEvent) bool { return a.version == b.version }
	if sortable {
		cmpVersion := func(a, b rangeEvent) int {
			switch {
			case a.parsed == nil && b.parsed == nil:
				return 0
			case a.parsed == nil: // introduced "0" sorts first
				return -1
			case b.parsed == nil:
				return 1
			case a.parsed.Less(b.parsed):
				return -1
			case b.parsed.Less(a.parsed):
				return 1
			}
			return 0
		}
		sort.SliceStable(evs, func(i, j int) bool {
			if c := cmpVersion(evs[i], evs[j]); c != 0 {
				return c < 0
			}
			return evs[i].kind < evs[j].kind
		})
		sameVersion = func(a, b rangeEvent) bool { return cmpVersion(a, b) == 0 }
	}

	open := false
	intro := ""
	for i := 0; i < len(evs); i++ {
		// The last event of a run at one version decides that version.
		for i+1 < len(evs) && sameVersion(evs[i], evs[i+1]) {
			i++
		}
		ev := evs[i]
		switch ev.kind {
		case evIntroduced:
			if !open {
				open = true
				intro = ev.version
				if intro == "0" {
					intro = ""
				}
			}
		case evLastAffected:
			if open {
				out = append(out, ExtractedRange{Pkg: pkg, Intro: intro, Fixed: ev.version, Kind: KindLastAffected, Adv: adv})
				open = false
			} else {
				out = append(out, ExtractedRange{Pkg: pkg, Intro: ev.version, Fixed: ev.version, Kind: KindPoint, Adv: adv})
			}
		case evFixed, evLimit:
			if open {
				out = append(out, ExtractedRange{Pkg: pkg, Intro: intro, Fixed: ev.version, Kind: KindFixedExclusive, Adv: adv})
				open = false
			}
		}
	}
	if open {
		out = append(out, ExtractedRange{Pkg: pkg, Intro: intro, Fixed: "", Kind: KindFixedExclusive, Adv: adv})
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
