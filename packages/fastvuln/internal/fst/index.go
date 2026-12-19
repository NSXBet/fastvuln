package fst

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"

	marisa "github.com/NSXBet/go-marisa-trie"
)

// pkgIndex maps a package name to its row in ranges.bin. fst.bin holds a
// MARISA trie followed by one little-endian uint32 offset per key ID plus a
// final end offset. The builder writes the rows in key-ID order, so row i is
// ranges.bin[off[i]:off[i+1]].
type pkgIndex struct {
	trie marisa.Trie
	offs []byte
}

// buildPkgIndex builds the trie over pkgs and returns it with the package of
// each key ID, the order the ranges rows must be written in.
func buildPkgIndex(pkgs []string) (*pkgIndex, []string, error) {
	var ks marisa.Keyset
	for _, p := range pkgs {
		ks.PushBackString(p)
	}
	ix := &pkgIndex{}
	if err := ix.trie.Build(&ks, 0); err != nil {
		return nil, nil, fmt.Errorf("fst: marisa build: %w", err)
	}
	order := make([]string, ix.trie.NumKeys())
	for i := 0; i < ks.Size(); i++ {
		k := ks.Key(i)
		order[k.ID()] = k.String()
	}
	return ix, order, nil
}

// encode appends the offsets (len(ends) = NumKeys, the end of each row) to
// the serialised trie.
func (ix *pkgIndex) encode(ends []uint64) ([]byte, error) {
	if len(ends) != ix.trie.NumKeys() {
		return nil, fmt.Errorf("fst: %d row ends for %d keys", len(ends), ix.trie.NumKeys())
	}
	var buf sliceWriter
	if err := ix.trie.Write(&buf); err != nil {
		return nil, fmt.Errorf("fst: marisa write: %w", err)
	}
	out := binary.LittleEndian.AppendUint32(buf, 0)
	for _, e := range ends {
		if e > math.MaxUint32 {
			return nil, fmt.Errorf("fst: ranges blob exceeds %d bytes", uint64(math.MaxUint32))
		}
		out = binary.LittleEndian.AppendUint32(out, uint32(e))
	}
	return out, nil
}

type sliceWriter []byte

func (w *sliceWriter) Write(p []byte) (int, error) { *w = append(*w, p...); return len(p), nil }

// loadPkgIndex maps b without copying it when b is 8-byte aligned.
func loadPkgIndex(b []byte) (ix *pkgIndex, err error) {
	defer func() {
		if r := recover(); r != nil {
			ix, err = nil, fmt.Errorf("fst: damaged index: %v", r)
		}
	}()
	ix = &pkgIndex{}
	if err := ix.trie.Map(b); err != nil {
		return nil, fmt.Errorf("fst: marisa map: %w", err)
	}
	n := ix.trie.IOSize()
	want := n + 4*(ix.trie.NumKeys()+1)
	if want != len(b) {
		return nil, fmt.Errorf("fst: index is %d bytes, want %d", len(b), want)
	}
	ix.offs = b[n:]
	prev := uint32(0)
	for i := 0; i <= ix.trie.NumKeys(); i++ {
		o := binary.LittleEndian.Uint32(ix.offs[4*i:])
		if o < prev {
			return nil, errors.New("fst: index offsets go backwards")
		}
		prev = o
	}
	return ix, nil
}

// row returns the ranges.bin span of key ID id.
func (ix *pkgIndex) row(id int) (off, length uint64) {
	a := binary.LittleEndian.Uint32(ix.offs[4*id:])
	b := binary.LittleEndian.Uint32(ix.offs[4*id+4:])
	return uint64(a), uint64(b - a)
}

// Get returns the row of pkg, packed as the vellum value was
// (offset<<24 | length), so callers keep their bounds checks.
func (ix *pkgIndex) Get(pkg []byte) (uint64, bool) {
	var a marisa.Agent
	a.SetQueryBytes(pkg)
	if !ix.trie.Lookup(&a) {
		return 0, false
	}
	off, n := ix.row(int(a.Key().ID()))
	if n > maxRowLen {
		return math.MaxUint64, true // out of the blob: callers answer Unknown
	}
	return off<<24 | n, true
}

// each calls fn for every package in byte order.
func (ix *pkgIndex) each(fn func(pkg string, off, length uint64) error) error {
	type kv struct {
		pkg string
		id  int
	}
	all := make([]kv, 0, ix.trie.NumKeys())
	var a marisa.Agent
	a.SetQuery("")
	for ix.trie.PredictiveSearch(&a) {
		all = append(all, kv{a.Key().String(), int(a.Key().ID())})
	}
	slices.SortFunc(all, func(x, y kv) int {
		switch {
		case x.pkg < y.pkg:
			return -1
		case x.pkg > y.pkg:
			return 1
		}
		return 0
	})
	for _, e := range all {
		off, n := ix.row(e.id)
		if err := fn(e.pkg, off, n); err != nil {
			return err
		}
	}
	return nil
}

// foldMatches returns every key equal to name under ASCII case folding,
// walking only prefixes the trie holds.
func (ix *pkgIndex) foldMatches(name string) []string {
	var out []string
	var a marisa.Agent
	has := func(prefix []byte) bool {
		a.SetQueryBytes(prefix)
		return ix.trie.PredictiveSearch(&a)
	}
	var walk func(prefix []byte)
	walk = func(prefix []byte) {
		i := len(prefix)
		if i == len(name) {
			a.SetQueryBytes(prefix)
			if ix.trie.Lookup(&a) {
				out = append(out, string(prefix))
			}
			return
		}
		c := foldASCII(name[i])
		cands := []byte{c}
		if c >= 'a' && c <= 'z' {
			cands = append(cands, c-('a'-'A'))
		}
		for _, b := range cands {
			next := append(prefix[:i:i], b)
			if has(next) {
				walk(next)
			}
		}
	}
	walk(make([]byte, 0, len(name)))
	return out
}
