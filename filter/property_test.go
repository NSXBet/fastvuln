//go:build property

package filter_test

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/NSXBet/fastvuln/filter"
)

// TestProperty_ZeroFalseNegatives_Large inserts N entries and verifies every one
// is reported present. Runs under -tags=property.
func TestProperty_ZeroFalseNegatives_Large(t *testing.T) {
	const n = 1_000_000
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	r := rand.New(rand.NewSource(1))
	keys := make([]string, 0, n)
	for i := 0; i < n; i++ {
		k := fmt.Sprintf("pkg-%d-%d", i, r.Int63())
		keys = append(keys, k)
		b.Add("npm", k)
	}
	f := b.Build()
	for _, k := range keys {
		got, err := f.MayContain("npm", k)
		if err != nil || !got {
			t.Fatalf("false negative for %q: got=%v err=%v", k, got, err)
		}
	}
}

// TestProperty_FPRWithinBudget verifies the observed FPR is within tolerance.
func TestProperty_FPRWithinBudget(t *testing.T) {
	const (
		n         = 1_000_000
		fpr       = 0.001
		queries   = 1_000_000
		tolerance = 1.5
	)
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: fpr})
	for i := 0; i < n; i++ {
		b.Add("npm", fmt.Sprintf("in-%d", i))
	}
	f := b.Build()

	hits := 0
	for i := 0; i < queries; i++ {
		got, err := f.MayContain("npm", fmt.Sprintf("out-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		if got {
			hits++
		}
	}
	observed := float64(hits) / float64(queries)
	budget := fpr * tolerance
	if observed > budget {
		t.Fatalf("observed FPR %.5f > budget %.5f (configured %.5f × %v)", observed, budget, fpr, tolerance)
	}
	t.Logf("observed FPR = %.5f, budget = %.5f", observed, budget)
}
