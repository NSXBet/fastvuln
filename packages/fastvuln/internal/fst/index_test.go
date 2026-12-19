package fst

import (
	"encoding/binary"
	"maps"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// The row ends must stay inside ranges.bin, or the index is refused at load.
func TestLoadPkgIndexChecksRangesSize(t *testing.T) {
	trie, order, err := buildPkgIndex([]string{"b", "a"})
	if err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 {
		t.Fatalf("order %v", order)
	}
	b, err := encodePkgIndex(trie, []uint64{3, 7})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadPkgIndex(b, 7); err != nil {
		t.Errorf("rows that fit: %v", err)
	}
	if _, err := loadPkgIndex(b, 6); err == nil {
		t.Error("loaded rows that end past ranges.bin")
	}
	// Ends near 1<<63 would overflow int where compaction slices ranges.bin.
	huge, err := encodePkgIndex(trie, []uint64{1 << 63, 1 << 63})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadPkgIndex(huge, 7); err == nil {
		t.Error("loaded rows that end at 1<<63")
	}
}

// A row in the middle that ends past ranges.bin, followed by a last row
// that ends exactly at it, answers Unknown and stops a compaction; an index
// whose last row ends short of ranges.bin does not load.
func TestPkgIndexRefusesAMiddleRowPastTheEnd(t *testing.T) {
	trie, order, err := buildPkgIndex([]string{"a", "b", "c"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := encodePkgIndex(trie, []uint64{5, 9, 15}) // 4-bit ends
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadPkgIndex(b, 16); err == nil {
		t.Error("loaded an index whose last row ends before ranges.bin does")
	}
	w := b[len(b)-16:] // the first of two packed words holds all three ends
	binary.LittleEndian.PutUint64(w, 5|9<<4|7<<8)
	ix, err := loadPkgIndex(b, 7)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := ix.Get([]byte(order[1])); !ok || v != math.MaxUint64 {
		t.Errorf("Get of the row past the end = %d, %v; want MaxUint64 (Unknown)", v, ok)
	}
	if v, ok := ix.Get([]byte(order[0])); !ok || v != 5 {
		t.Errorf("Get of a sound row = %d, %v", v, ok)
	}
	if err := ix.each(func(string, uint64, uint64) error { return nil }); err == nil {
		t.Error("each walked a row past the end")
	}
}

// A row in the middle that goes backwards is not walked at load: reading it
// answers Unknown, and a compaction walking the index stops with an error.
func TestPkgIndexRefusesABackwardRowWhenRead(t *testing.T) {
	trie, order, err := buildPkgIndex([]string{"a", "b", "c"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := encodePkgIndex(trie, []uint64{5, 5, 7})
	if err != nil {
		t.Fatal(err)
	}
	// Three 3-bit ends in the first packed word, the second of two words:
	// make the second end 2, before the first.
	w := b[len(b)-16:]
	binary.LittleEndian.PutUint64(w, 5|2<<3|7<<6)
	ix, err := loadPkgIndex(b, 7)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := ix.Get([]byte(order[1])); !ok || v != math.MaxUint64 {
		t.Errorf("Get of the backward row = %d, %v; want MaxUint64 (Unknown)", v, ok)
	}
	if v, ok := ix.Get([]byte(order[0])); !ok || v != 0<<24|5 {
		t.Errorf("Get of a sound row = %d, %v", v, ok)
	}
	if err := ix.each(func(string, uint64, uint64) error { return nil }); err == nil {
		t.Error("each walked a backward row")
	}
}

// The index against a map: every package gets back its own row, every other
// name misses, each walks the packages in byte order and foldMatches finds
// exactly the ASCII case variants. Names mix the shapes the shards hold
// (scoped npm, Go paths, PyPI, case variants, shared prefixes, odd bytes).
func TestPkgIndexMatchesMap(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	parts := []string{"", "a", "A", "react", "React", "@types/", "github.com/", "x/", "-", ".", "_", "0", "é", "É", "K", "k", "\x00", "\xff", "py", "Py", "lib"}
	for round := 0; round < 50; round++ {
		set := map[string]bool{}
		for range 1 + rng.IntN(300) {
			var b strings.Builder
			for range 1 + rng.IntN(5) {
				b.WriteString(parts[rng.IntN(len(parts))])
			}
			if b.Len() > 0 {
				set[b.String()] = true
			}
		}
		pkgs := slices.Collect(maps.Keys(set))
		trie, order, err := buildPkgIndex(pkgs)
		if err != nil {
			t.Fatal(err)
		}
		sorted := slices.Sorted(maps.Keys(set))
		if !slices.Equal(slices.Sorted(slices.Values(order)), sorted) {
			t.Fatalf("order %q is not the packages", order)
		}
		// Rows by key ID, some empty, written in order.
		ends := make([]uint64, len(order))
		want := map[string][2]uint64{}
		end := uint64(0)
		for i, p := range order {
			n := uint64(rng.IntN(3)) * uint64(1+rng.IntN(40))
			want[p] = [2]uint64{end, n}
			end += n
			ends[i] = end
		}
		b, err := encodePkgIndex(trie, ends)
		if err != nil {
			t.Fatal(err)
		}
		ix, err := loadPkgIndex(b, int(end))
		if err != nil {
			t.Fatal(err)
		}
		for p, w := range want {
			v, ok := ix.Get([]byte(p))
			if !ok || v != w[0]<<24|w[1] {
				t.Fatalf("Get(%q) = %d, %v; want row %v", p, v, ok, w)
			}
			for _, miss := range []string{p + "\x00", p[:len(p)-1], strings.ToUpper(p) + "!"} {
				if _, ok := ix.Get([]byte(miss)); ok != set[miss] {
					t.Fatalf("Get(%q) = %v, in set %v", miss, ok, set[miss])
				}
			}
			var folds []string
			for _, q := range sorted {
				if asciiLower(q) == asciiLower(p) {
					folds = append(folds, q)
				}
			}
			if got := ix.foldMatches(p); !slices.Equal(got, folds) {
				t.Fatalf("foldMatches(%q) = %q, want %q", p, got, folds)
			}
		}
		var walked []string
		err = ix.each(func(p string, off, n uint64) error {
			if w := want[p]; w != [2]uint64{off, n} {
				t.Fatalf("each %q row (%d,%d), want %v", p, off, n, w)
			}
			walked = append(walked, p)
			return nil
		})
		if err != nil || !slices.Equal(walked, sorted) {
			t.Fatalf("each walked %q, %v", walked, err)
		}
	}
}

// asciiLower folds only A-Z, as npm names fold; strings.EqualFold alone
// would also fold non-ASCII letters.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// FuzzLoadPkgIndex feeds arbitrary bytes to loadPkgIndex: it refuses them,
// or every row it serves lies inside ranges.bin.
func FuzzLoadPkgIndex(f *testing.F) {
	trie, _, err := buildPkgIndex([]string{"react", "React", "@types/node", "lodash", "lodash.merge"})
	if err != nil {
		f.Fatal(err)
	}
	b, err := encodePkgIndex(trie, []uint64{0, 9, 9, 30, 64})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b, 64)
	f.Add(b, 10)
	f.Add([]byte{}, 0)
	f.Fuzz(func(t *testing.T, data []byte, rangesLen int) {
		if rangesLen < 0 {
			return
		}
		ix, err := loadPkgIndex(data, rangesLen)
		if err != nil {
			return
		}
		n := 0
		_ = ix.each(func(p string, off, length uint64) error {
			if n++; n > ix.rows {
				t.Fatalf("each yields more than %d rows", ix.rows)
			}
			if off+length > uint64(rangesLen) || off+length < off {
				t.Fatalf("row of %q [%d,+%d) past ranges.bin %d", p, off, length, rangesLen)
			}
			if v, ok := ix.Get([]byte(p)); !ok || v != off<<24|length && v != math.MaxUint64 {
				t.Fatalf("Get(%q) = %d, %v; each gave (%d,%d)", p, v, ok, off, length)
			}
			ix.foldMatches(p)
			return nil
		})
	})
}
