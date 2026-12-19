package fst

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"

	"github.com/NSXBet/fbr-collections/pkg/marisa"
)

// pkgIndex maps a package name to its row in ranges.bin. The builder writes
// the rows in trie key-ID order, so row i is ranges.bin[end(i-1):end(i)].
//
// fst.bin layout, little-endian, every section 8-byte aligned so the trie is
// used in place:
//
//	u64 trie bytes | MARISA trie (padded to 8)
//	u64 rows | u64 width | anchors: u64 per block of indexBlock rows (the end
//	of the row before the block) | packed: per row, its end minus the
//	block's anchor, in width bits
type pkgIndex struct {
	trie    *marisa.Trie
	limit   uint64 // size of ranges.bin: no row may end past it
	rows    int
	width   uint
	anchors []byte // u64 each
	packed  []byte // u64 words
}

const indexBlock = 64

// buildPkgIndex builds the trie over pkgs and returns the package of each
// key ID, the order the ranges rows must be written in.
func buildPkgIndex(pkgs []string) (*marisa.Trie, []string, error) {
	// One level: a lookup walks no nested trie. A cache of a sixteenth of
	// the nodes buys the speed of vellum back (356 against 448 ns per npm
	// lookup with the default 256) for 0.37 MB (ADR-0023).
	t, err := marisa.BuildStrings(pkgs, &marisa.Options{Levels: 1, CacheDivisor: 16})
	if err != nil {
		return nil, nil, fmt.Errorf("fst: marisa build: %w", err)
	}
	order := make([]string, t.Len())
	for id, k := range t.All() {
		order[id] = string(k)
	}
	return t, order, nil
}

// encodePkgIndex serialises t and the end offset of each row (by key ID).
func encodePkgIndex(t *marisa.Trie, ends []uint64) ([]byte, error) {
	if len(ends) != t.Len() {
		return nil, fmt.Errorf("fst: %d row ends for %d keys", len(ends), t.Len())
	}
	out := make([]byte, 8)
	out, err := t.AppendBinary(out)
	if err != nil {
		return nil, err
	}
	binary.LittleEndian.PutUint64(out, uint64(len(out)-8))
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	var width uint
	anchors := make([]uint64, 0, len(ends)/indexBlock+1)
	prev := uint64(0)
	for i, e := range ends {
		if e < prev {
			return nil, errors.New("fst: row ends go backwards")
		}
		prev = e
		if i%indexBlock == 0 {
			a := uint64(0)
			if i > 0 {
				a = ends[i-1]
			}
			anchors = append(anchors, a)
		}
		width = max(width, uint(bits.Len64(e-anchors[len(anchors)-1])))
	}
	out = binary.LittleEndian.AppendUint64(out, uint64(len(ends)))
	out = binary.LittleEndian.AppendUint64(out, uint64(width))
	for _, a := range anchors {
		out = binary.LittleEndian.AppendUint64(out, a)
	}
	words := make([]uint64, (len(ends)*int(width)+63)/64+1)
	for i, e := range ends {
		x := e - anchors[i/indexBlock]
		p := uint(i) * width
		words[p>>6] |= x << (p & 63)
		if p&63+width > 64 {
			words[p>>6+1] |= x >> (64 - p&63)
		}
	}
	for _, w := range words {
		out = binary.LittleEndian.AppendUint64(out, w)
	}
	return out, nil
}

// loadPkgIndex uses b in place. marisa.Load checks the trie and this the
// offsets' layout; each row is checked against the size of ranges.bin when it
// is read (row), so no row a lookup or a compaction reads can fall outside it,
// and opening a shard does not walk every row.
func loadPkgIndex(b []byte, rangesLen int) (*pkgIndex, error) {
	bad := func(what string) error { return fmt.Errorf("fst: damaged index: %s", what) }
	if len(b) < 8 {
		return nil, bad("too short")
	}
	n := binary.LittleEndian.Uint64(b)
	if n > uint64(len(b)-8) {
		return nil, bad("trie length")
	}
	t, err := marisa.Load(b[8 : 8+n])
	if err != nil {
		return nil, fmt.Errorf("fst: damaged index: %w", err)
	}
	rest := b[(8+n+7)&^7:]
	if len(rest) < 16 {
		return nil, bad("no offsets")
	}
	ix := &pkgIndex{trie: t, limit: uint64(rangesLen), rows: int(binary.LittleEndian.Uint64(rest)), width: uint(binary.LittleEndian.Uint64(rest[8:]))}
	if ix.rows != t.Len() || ix.width > 64 {
		return nil, bad("offsets header")
	}
	nAnchors := (ix.rows + indexBlock - 1) / indexBlock
	nWords := (ix.rows*int(ix.width)+63)/64 + 1
	if len(rest) != 16+8*(nAnchors+nWords) {
		return nil, bad("offsets size")
	}
	ix.anchors = rest[16 : 16+8*nAnchors]
	ix.packed = rest[16+8*nAnchors:]
	// The builder writes ranges.bin as exactly the rows, so the last row ends
	// where it ends: a shorter table would leave rows nobody reads.
	last := uint64(0)
	if ix.rows > 0 {
		var ok bool
		if last, ok = ix.end(ix.rows - 1); !ok {
			return nil, bad("offsets overflow")
		}
	}
	if last != ix.limit {
		return nil, bad("offsets do not end at the end of ranges.bin")
	}
	return ix, nil
}

func (ix *pkgIndex) end(i int) (uint64, bool) {
	a := binary.LittleEndian.Uint64(ix.anchors[8*(i/indexBlock):])
	var x uint64
	if ix.width > 0 {
		p := uint(i) * ix.width
		x = binary.LittleEndian.Uint64(ix.packed[8*(p>>6):]) >> (p & 63)
		if p&63+ix.width > 64 {
			x |= binary.LittleEndian.Uint64(ix.packed[8*(p>>6+1):]) << (64 - p&63)
		}
		if ix.width < 64 {
			x &= 1<<ix.width - 1
		}
	}
	e := a + x
	return e, e >= a
}

// row returns the ranges.bin span of key ID id, or false when the index is
// damaged there: the span goes backwards or past ranges.bin.
func (ix *pkgIndex) row(id int) (off, length uint64, ok bool) {
	start, okStart := uint64(0), true
	if id > 0 {
		start, okStart = ix.end(id - 1)
	}
	end, okEnd := ix.end(id)
	if !okStart || !okEnd || end < start || end > ix.limit {
		return 0, 0, false
	}
	return start, end - start, true
}

// Get returns the row of pkg packed as the old FST value (offset<<24 |
// length), which callers bounds-check against ranges.bin.
func (ix *pkgIndex) Get(pkg []byte) (uint64, bool) {
	id, ok := ix.trie.Lookup(pkg)
	if !ok {
		return 0, false
	}
	off, n, ok := ix.row(id)
	if !ok || n > maxRowLen || off > maxBlobOffset {
		return math.MaxUint64, true // outside the blob: callers answer Unknown
	}
	return off<<24 | n, true
}

// each calls fn for every package in byte order.
func (ix *pkgIndex) each(fn func(pkg string, off, length uint64) error) error {
	for id, k := range ix.trie.All() {
		off, n, ok := ix.row(id)
		if !ok {
			return fmt.Errorf("fst: damaged index: row of %q outside ranges.bin", k)
		}
		if err := fn(string(k), off, n); err != nil {
			return err
		}
	}
	return nil
}

// foldMatches returns every key equal to name under ASCII case folding.
func (ix *pkgIndex) foldMatches(name string) []string {
	var out []string
	for _, k := range ix.trie.EqualFold([]byte(name)) {
		out = append(out, string(k))
	}
	return out
}
