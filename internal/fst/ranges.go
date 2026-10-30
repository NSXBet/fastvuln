package fst

import (
	"encoding/binary"
	"fmt"
)

const (
	KindFixedExclusive uint8 = 0
	KindLastAffected   uint8 = 1
	KindPoint          uint8 = 2
)

// RangeRow is one decoded range entry for a single advisory.
type RangeRow struct {
	IntroID uint32
	FixID   uint32
	Kind    uint8
	AdvID   uint32
}

// EncodeRanges encodes a slice of RangeRows into the binary format.
func EncodeRanges(rows []RangeRow) []byte {
	tmp := make([]byte, binary.MaxVarintLen64)
	out := make([]byte, 0, binary.MaxVarintLen64+len(rows)*8)
	n := binary.PutUvarint(tmp, uint64(len(rows)))
	out = append(out, tmp[:n]...)
	for _, r := range rows {
		n = binary.PutUvarint(tmp, uint64(r.IntroID))
		out = append(out, tmp[:n]...)
		n = binary.PutUvarint(tmp, uint64(r.FixID))
		out = append(out, tmp[:n]...)
		out = append(out, r.Kind)
		n = binary.PutUvarint(tmp, uint64(r.AdvID))
		out = append(out, tmp[:n]...)
	}
	return out
}

// DecodeRanges decodes the binary format back into RangeRows.
func DecodeRanges(b []byte) ([]RangeRow, error) {
	count, n := binary.Uvarint(b)
	if n <= 0 {
		return nil, fmt.Errorf("fst: decode ranges: bad uvarint count")
	}
	b = b[n:]
	rows := make([]RangeRow, 0, count)
	for i := uint64(0); i < count; i++ {
		introID, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, fmt.Errorf("fst: decode ranges: bad introID at row %d", i)
		}
		b = b[n:]
		fixID, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, fmt.Errorf("fst: decode ranges: bad fixID at row %d", i)
		}
		b = b[n:]
		if len(b) == 0 {
			return nil, fmt.Errorf("fst: decode ranges: missing kind at row %d", i)
		}
		kind := b[0]
		b = b[1:]
		advID, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, fmt.Errorf("fst: decode ranges: bad advID at row %d", i)
		}
		b = b[n:]
		rows = append(rows, RangeRow{
			IntroID: uint32(introID),
			FixID:   uint32(fixID),
			Kind:    kind,
			AdvID:   uint32(advID),
		})
	}
	return rows, nil
}

// RangeContains returns true if qv falls in the range described by intro/fixed/kind.
// intro="" or intro=="0" means no lower bound; fixed=="" (with kind!=KindPoint) means no upper bound.
// A bound that doesn't parse yields false; use rangeContains to tell that apart.
func RangeContains(shard string, qv CanonicalVersion, intro, fixed string, kind uint8) bool {
	contains, _ := rangeContains(shard, qv, intro, fixed, kind)
	return contains
}

// rangeContains is RangeContains plus whether the range could be evaluated at
// all: evaluable=false means a bound didn't parse (or the kind is unknown), so
// "not contained" is not a real answer.
func rangeContains(shard string, qv CanonicalVersion, intro, fixed string, kind uint8) (contains, evaluable bool) {
	introUnbounded := intro == "" || intro == "0"
	fixedUnbounded := fixed == "" && kind != KindPoint

	// An enumerated version that doesn't parse can never equal a query that
	// did (both go through the same parser), so it definitively doesn't match.
	// Interval bounds have no such shortcut: an unparseable one leaves the
	// range genuinely undecided.
	if kind == KindPoint && !introUnbounded {
		v, ok := ParseVersion(shard, intro)
		if !ok {
			return false, true
		}
		return v.Equal(qv), true
	}

	var introV, fixedV CanonicalVersion
	if !introUnbounded {
		v, ok := ParseVersion(shard, intro)
		if !ok {
			return false, false
		}
		introV = v
	}
	if !fixedUnbounded {
		v, ok := ParseVersion(shard, fixed)
		if !ok {
			return false, false
		}
		fixedV = v
	}

	if !introUnbounded && qv.Less(introV) {
		return false, true
	}

	switch kind {
	case KindPoint:
		if introUnbounded {
			return false, false
		}
		return introV.Equal(qv), true
	case KindFixedExclusive:
		if fixedUnbounded {
			return true, true
		}
		return qv.Less(fixedV), true
	case KindLastAffected:
		if fixedUnbounded {
			return true, true
		}
		return !fixedV.Less(qv), true
	}
	return false, false
}
