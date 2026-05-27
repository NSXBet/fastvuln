package filter_test

import (
	"fmt"
	"testing"

	"github.com/NSXBet/fastvuln/filter"
)

func BenchmarkMayContain_Hit(b *testing.B) {
	bd := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	for i := 0; i < 10000; i++ {
		bd.Add("npm", fmt.Sprintf("pkg-%d", i))
	}
	f := bd.Build()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = f.MayContain("npm", "pkg-1234")
	}
}

func BenchmarkMayContain_Miss(b *testing.B) {
	bd := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	for i := 0; i < 10000; i++ {
		bd.Add("npm", fmt.Sprintf("pkg-%d", i))
	}
	f := bd.Build()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = f.MayContain("npm", "definitely-not-in-the-set-zzz")
	}
}
