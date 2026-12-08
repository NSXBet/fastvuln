package fst

import (
	"fmt"
	"testing"
)

// A PyPI package whose advisories enumerate many versions (OSV PyPI records
// list every affected release), queried at a version none of them cover — the
// worst case for a lookup, which compares against every stored version.
// Re-parsing each stored bound per lookup cost ~2 ms and ~58k allocations
// here; the per-snapshot version cache brings it to tens of µs.
func BenchmarkCheckPyPIManyPoints(b *testing.B) {
	var rs []ExtractedRange
	for i := 0; i < 2000; i++ {
		v := fmt.Sprintf("1.%d.%d", i/50, i%50)
		rs = append(rs, ExtractedRange{Pkg: "heavy", Intro: v, Fixed: v, Kind: KindPoint, Adv: fmt.Sprintf("A%d", i%40)})
	}
	e := makeTestEngine(b, "PyPI", rs)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Check("PyPI", "heavy", "9.0.0")
	}
}

// The same package after a delta moved it into the secondary layer.
func BenchmarkCheckPyPIManyPointsSecondary(b *testing.B) {
	var rs []ExtractedRange
	for i := 0; i < 2000; i++ {
		v := fmt.Sprintf("1.%d.%d", i/50, i%50)
		rs = append(rs, ExtractedRange{Pkg: "heavy", Intro: v, Fixed: v, Kind: KindPoint, Adv: "A"})
	}
	base, err := BuildShardFromRanges("PyPI", nil)
	if err != nil {
		b.Fatal(err)
	}
	d, err := ApplyDelta(base, []string{"A"}, rs, 1<<30)
	if err != nil {
		b.Fatal(err)
	}
	e := buildEngineFromShardData(b, "PyPI", d)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Check("PyPI", "heavy", "9.0.0")
	}
}
